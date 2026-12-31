#!/usr/bin/env python3
"""SQIsign-26: Unhedged signing derives every signing stream from one 48-byte seed, so cross-message seed reuse is publicly detectable.

Verifies on unmodified pinned SQIsign sources (with all builds confined to a
temporary directory):

1. Specification and 3-tree source pins:
   - Pins SQIsign-spec.pdf SHA-256 and checks pdftotext anchors for Algorithm
     3.23 (SQIsign.Sign, physical p. 24) and Lemma 8.1.2 (stated special
     soundness for ROneEnd, physical p. 105). Lemma 8.1.2 is cited only as the
     specification's stated property; no public-only OneEnd extractor is
     executed or claimed.
   - Pins prng.c, prng.h, sign.c, verify.c, and common.c across all three
     submitted trees (Reference_Implementation, broadwell, and arm64) and
     verifies that protocols_sign derives "def", "com", and "res" from the
     48-byte randombytes seed without mixing sk or m.
2. Live all-level (p324_3, p500_27, p664_17) Reference public offline detection
   witness:
   - Uses controlled deterministic DRBG replay through nist_sig_seed, not an
     observed external randombytes malfunction. Confirms at all three levels
     that signing two distinct messages m_1 != m_2 under a repeated 48-byte
     DRBG seed yields two distinct valid
     signatures (crypto_sign_open == 0, sig_1 != sig_2, chl_1 != chl_2) whose
     public-only verification reconstruction recovers byte-identical normalized
     Montgomery coefficients A(E_com) matching SHAKE256("SQI" || pk || A(E_com) || m_i),
     whereas fresh-seed/same-message controls produce distinct A(E_com).
     An unhedged same-seed/same-message control must be byte-identical.
3. Hedged control (temporary source patch, p324_3 only):
   - A temporary hedged p324_3 copy (deriving the 48-byte root seed via
     SHAKE256("SQI-hedge" || seed || sk || m)) produces signatures accepted by
     the unmodified verifier whose A(E_com) differs across m_1 != m_2 even when
     the 48-byte external RNG output repeats. This patch changes deterministic
     signing and KAT outputs; it is a control, not a drop-in fix.

Only Reference libraries are built; broadwell and arm64 share the pinned files
byte-for-byte.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler, make, pdftotext, or submission tree).
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEME = ROOT / "SQIsign"
SPEC = SCHEME / "SQIsign-spec.pdf"
PACKAGE = SCHEME / "submission/SQIsign"
REF = PACKAGE / "Reference_Implementation"

SPEC_SHA256 = "843912e5eb3dee20288af9fc9f01c0e1f1055834d3ce87c4687795c13adfd73c"
TREES = (
    "Reference_Implementation",
    "Additional_Implementations/broadwell",
    "Additional_Implementations/arm64",
)
PINNED_FILES = {
    "src/common/generic/prng.c": "e0bb0b523539d313666cf6fdd403e1c00d49801b39fdd810e716ad4673ce6c96",
    "src/common/generic/include/prng.h": "8b0f4514ae036446f61a217d5b5323b82d8a74c5216454139ecd85c1e139fc76",
    "src/signature/ref/lvlx/sign.c": "bd85afe08014ce00bd2f839257735eb9c302bd2271044b644b06588474a21dd8",
    "src/verification/ref/lvlx/verify.c": "b1f3f7ea681cd1ed25d122bcb753a215bef147c4e8756edc0da0e2c55423a665",
    "src/verification/ref/lvlx/common.c": "e4095504dc9976b347f80d1a9c9fcf498bb2b4042e5647e4fe7ec26a3a037dbf",
}

LEVELS = {
    "p324_3": {"p": 3 * (1 << 324) - 1, "lambda": 128, "e_rsp": 196, "f": 324, "fp2_bytes": 82, "chl_bytes": 16},
    "p500_27": {"p": 27 * (1 << 500) - 1, "lambda": 192, "e_rsp": 302, "f": 500, "fp2_bytes": 128, "chl_bytes": 24},
    "p664_17": {"p": 17 * (1 << 664) - 1, "lambda": 256, "e_rsp": 400, "f": 664, "fp2_bytes": 168, "chl_bytes": 32},
}

MSG_1 = b"SQIsign-26 cross-message commitment witness: message alpha"
MSG_2 = b"SQIsign-26 cross-message commitment witness: message beta"

DRIVER_C = r"""
#include <stdint.h>
#include <string.h>
#include <fp2.h>
#include <ec.h>
#include <isog.h>
#include <hd.h>
#include <id2iso.h>
#include <biextension.h>
#include <verification.h>
#include <encoded_sizes.h>

/* Reconstruct normalized A(E_com) and parsed challenge bytes from public (pk, sig) alone. */
__attribute__((visibility("default")))
int sq26_public_reconstruct_ecom(const uint8_t *pk_bytes,
                                 const uint8_t *sig_bytes,
                                 uint8_t *out_ecom_A,
                                 uint8_t *out_chl)
{
    public_key_t pk;
    signature_t sig;
    public_key_from_bytes(&pk, pk_bytes);
    signature_from_bytes(&sig, sig_bytes);

    if (!ec_curve_verify_A(&pk.curve.A))
        return 0;

    ec_curve_t E_aux;
    if (!ec_curve_init_from_A(&E_aux, &sig.E_aux_A))
        return 0;

    ec_basis_t bas_EA;
    ec_isog_even_t phi_chall;
    ec_copy_curve(&phi_chall.curve, &pk.curve);
    phi_chall.length = CHALLENGE_BITS + EC_EXTRA_TORSION;
    if (!ec_curve_to_basis_2f_from_hint(&bas_EA, &phi_chall.curve, phi_chall.length, pk.hint_pk))
        return 0;
    if (!ec_ladder3pt(&phi_chall.kernel, sig.chall_coeff, &bas_EA.P, &bas_EA.Q, &bas_EA.PmQ, &phi_chall.curve))
        return 0;

    ec_curve_t E_chall;
    ec_copy_curve(&E_chall, &phi_chall.curve);
    if (iso_isogeny_2chain(&E_chall, &phi_chall))
        return 0;

    ec_basis_t B_chall_can, B_aux_can;
    if (!ec_curve_to_basis_2f_from_hint(&B_chall_can, &E_chall, RESPONSE_BITS + HD_EXTRA_TORSION, sig.hint_chall))
        return 0;
    if (!ec_curve_to_basis_2f_from_hint(&B_aux_can, &E_aux, RESPONSE_BITS + HD_EXTRA_TORSION, sig.hint_aux))
        return 0;

    {
        ec_basis_t tmp = B_chall_can;
        if (!ec_biscalar_mul_verif(&B_chall_can.P, sig.mat_Bchall_can_to_B_chall[0][0],
                                   sig.mat_Bchall_can_to_B_chall[1][0],
                                   RESPONSE_BITS + HD_EXTRA_TORSION, &tmp, &E_chall))
            return 0;
        if (!ec_biscalar_mul_verif(&B_chall_can.Q, sig.mat_Bchall_can_to_B_chall[0][1],
                                   sig.mat_Bchall_can_to_B_chall[1][1],
                                   RESPONSE_BITS + HD_EXTRA_TORSION, &tmp, &E_chall))
            return 0;
    }

    theta_couple_curve_t dom = { E_chall, E_aux }, cod;
    theta_kernel_couple_points_t ker2d;
    theta_copy_bases_to_kernel(&ker2d, &B_chall_can, &B_aux_can);
    if (!theta_chain_compute_and_eval_verify(RESPONSE_BITS, &dom, &ker2d, &cod, NULL, 0))
        return 0;

    ec_normalize_curve(&cod.E1);
    fp2_encode(out_ecom_A, &cod.E1.A);
    memcpy(out_chl, sig.chall_coeff, CHALLENGE_BYTES);
    return 1;
}

"""


class ApiMeta(ctypes.Structure):
    _fields_ = [
        ("abi", ctypes.c_uint32),
        ("scheme", ctypes.c_char_p),
        ("parameter", ctypes.c_char_p),
        ("implementation", ctypes.c_char_p),
        ("pk", ctypes.c_uint64),
        ("sk", ctypes.c_uint64),
        ("sig", ctypes.c_uint64),
    ]


def cbuf(data: bytes | int):
    if isinstance(data, int):
        return (ctypes.c_ubyte * data)()
    return (ctypes.c_ubyte * len(data)).from_buffer_copy(data)


def norm_ws(text: str) -> str:
    return (
        re.sub(r"[\s\x00-\x1f]+", "", text)
        .replace("\u2019", "'")
        .replace("\u2032", "'")
        .replace("\u2212", "-")
        .replace("\ufb01", "fi")
        .replace("\ufb02", "fl")
    )


def find_compiler() -> str | None:
    for cand in (os.environ.get("CC"), "cc", "gcc", "clang"):
        if cand and shutil.which(cand):
            return cand
    return None


def extract_pdf_page(page: int) -> str:
    proc = subprocess.run(
        ["pdftotext", "-f", str(page), "-l", str(page), str(SPEC), "-"],
        capture_output=True,
        text=True,
        check=True,
    )
    return norm_ws(proc.stdout)


def load_lib(path: Path):
    lib = ctypes.CDLL(str(path))
    bp = ctypes.POINTER(ctypes.c_ubyte)
    lib.nist_sig_get_api.restype = ctypes.POINTER(ApiMeta)
    lib.nist_sig_seed.argtypes = [bp]
    lib.nist_sig_seed.restype = ctypes.c_int
    lib.nist_sig_keypair.argtypes = [bp, bp]
    lib.nist_sig_keypair.restype = ctypes.c_int
    lib.nist_sig_sign.argtypes = [bp, ctypes.POINTER(ctypes.c_uint64), bp, ctypes.c_uint64, bp]
    lib.nist_sig_sign.restype = ctypes.c_int
    lib.nist_sig_open.argtypes = [bp, ctypes.POINTER(ctypes.c_uint64), bp, ctypes.c_uint64, bp]
    lib.nist_sig_open.restype = ctypes.c_int
    lib.sq26_public_reconstruct_ecom.argtypes = [bp, bp, bp, bp]
    lib.sq26_public_reconstruct_ecom.restype = ctypes.c_int
    return lib


def apply_hedged_patch(hedged_ref: Path) -> None:
    prng_h = hedged_ref / "src/common/generic/include/prng.h"
    prng_c = hedged_ref / "src/common/generic/prng.c"
    sign_c = hedged_ref / "src/signature/ref/lvlx/sign.c"

    h_txt = prng_h.read_text(encoding="utf-8")
    target_h = "int prng_seed(void);"
    if h_txt.count(target_h) != 1:
        raise RuntimeError("unexpected prng.h structure while building hedged control")
    prng_h.write_text(
        h_txt.replace(
            target_h,
            "int prng_seed(void);\nint prng_seed_hedged(const unsigned char *sk_bytes, size_t sk_len, const unsigned char *m, size_t mlen);",
            1,
        ),
        encoding="utf-8",
    )

    c_txt = prng_c.read_text(encoding="utf-8")
    hedged_fn = r"""
int
prng_seed_hedged(const unsigned char *sk_bytes, size_t sk_len, const unsigned char *m, size_t mlen)
{
    unsigned char raw_seed[PRNG_SEED_BYTES];
    prng_root.seeded = 0;
    if (randombytes(raw_seed, PRNG_SEED_BYTES) != 0) {
        prng_clear();
        return -1;
    }
    shake256incctx hctx;
    shake256_inc_init(&hctx);
    shake256_inc_absorb(&hctx, (const unsigned char *)"SQI-hedge", 9);
    shake256_inc_absorb(&hctx, raw_seed, PRNG_SEED_BYTES);
    shake256_inc_absorb(&hctx, sk_bytes, sk_len);
    shake256_inc_absorb(&hctx, m, mlen);
    shake256_inc_finalize(&hctx);
    shake256_inc_squeeze(prng_root.seed, PRNG_SEED_BYTES, &hctx);
    shake256_inc_ctx_release(&hctx);
    sqisign_secure_clear(raw_seed, sizeof(raw_seed));
    prng_root.seeded = PRNG_SEEDED_MAGIC;
    if (prng_domain_seed(&PRNG_default_domain, DS_DEFAULT_DOMAIN) != 0) {
        prng_clear();
        return -1;
    }
    return 0;
}
"""
    prng_c.write_text(c_txt + "\n" + hedged_fn, encoding="utf-8")

    s_txt = sign_c.read_text(encoding="utf-8")
    target_s = "    if (prng_seed() != 0)\n        return 0;"
    replacement_s = (
        "    {\n"
        "        unsigned char sk_ser[SECRETKEY_BYTES];\n"
        "        secret_key_to_bytes(sk_ser, sk, pk);\n"
        "        int hrc = prng_seed_hedged(sk_ser, sizeof(sk_ser), m, l);\n"
        "        memset(sk_ser, 0, sizeof(sk_ser));\n"
        "        if (hrc != 0)\n"
        "            return 0;\n"
        "    }"
    )
    if s_txt.count(target_s) != 1:
        raise RuntimeError("unexpected sign.c structure while building hedged control")
    sign_c.write_text(s_txt.replace(target_s, replacement_s, 1), encoding="utf-8")


def make_compile_cmd(parameter: str, out_so: Path, driver_c: Path, ref_override: Path | None = None) -> list[str]:
    dry = subprocess.run(
        ["make", "--no-print-directory", "-n", "-B", "-C", str(SCHEME), f"lib/{parameter}.so"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if dry.returncode != 0:
        raise RuntimeError(dry.stdout + dry.stderr)
    line = next((item for item in dry.stdout.splitlines() if " -shared " in item), None)
    if line is None:
        raise RuntimeError(f"could not obtain compile command for {parameter}")
    cmd = shlex.split(line)
    if ref_override is not None:
        cmd = [tok.replace("submission/SQIsign/Reference_Implementation", str(ref_override)) for tok in cmd]
    cmd[cmd.index("-o") + 1] = str(out_so)
    cmd.insert(cmd.index("-lm"), str(driver_c))
    return cmd


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="optional path to write JSON report")
    args = parser.parse_args()

    result: dict = {
        "id": "SQIsign-26",
        "scheme": "SQIsign",
        "severity": "Informational",
        "status": "SKIP",
    }

    missing_tools = []
    if find_compiler() is None:
        missing_tools.append("C compiler (cc/gcc/clang)")
    if shutil.which("make") is None:
        missing_tools.append("make")
    if shutil.which("pdftotext") is None:
        missing_tools.append("pdftotext")
    if missing_tools or not SPEC.is_file() or not REF.is_dir():
        reason = (
            "missing required tool(s): " + ", ".join(missing_tools)
            if missing_tools
            else "missing SQIsign-spec.pdf or official SQIsign submission sources"
        )
        result["reason"] = reason
        rendered = json.dumps(result, indent=2) + "\n"
        sys.stdout.write(f"SKIP: {reason}\n")
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        return 77

    checks: dict[str, bool] = {}

    # 1. Specification and 3-tree source pins
    spec_hash = hashlib.sha256(SPEC.read_bytes()).hexdigest()
    checks["spec_pdf_sha256_pinned"] = spec_hash == SPEC_SHA256

    p24 = extract_pdf_page(24)
    p105 = extract_pdf_page(105)
    checks["spec_p24_alg_3_23_unhedged_prng_domains"] = all(
        anchor in p24
        for anchor in (
            "Algorithm3.23SQIsign.Sign(sk:SecretKey,msg:Bytes,seed:Bytes):Signature",
            'prngdef<-PRNG.Init(seed,"def")'.replace("<-", "\u2190"),
            'prngcom<-PRNG.Init(seed,"com")'.replace("<-", "\u2190"),
            'prngres<-PRNG.Init(seed,"res")'.replace("<-", "\u2190"),
            "Icom\u2190UniformO0ClassSampling(2,prngcom)",
            "Ecom,Bcom\u2190IdealToIsogeny(Icom,prngdef)",
        )
    )
    checks["spec_p105_lemma_8_1_2_text_context_only"] = (
        "Lemma8.1.2.TheSQIsign" in p105
        and "ROneEnd=" in p105
        and "End(Epk)\\Zinefficientrepresentationwithdeg(" in p105
    )
    all_hashes_ok = True
    for tree in TREES:
        for rel, expected in PINNED_FILES.items():
            fp = PACKAGE / tree / rel
            if not fp.is_file() or hashlib.sha256(fp.read_bytes()).hexdigest() != expected:
                all_hashes_ok = False
    checks["all_15_three_tree_source_digests_match"] = all_hashes_ok

    prng_c_txt = (REF / "src/common/generic/prng.c").read_text(encoding="utf-8")
    sign_c_txt = (REF / "src/signature/ref/lvlx/sign.c").read_text(encoding="utf-8")
    body_sign = sign_c_txt[sign_c_txt.index("protocols_sign("):]
    checks["source_prng_absorbs_only_48byte_root_seed_and_3byte_domain"] = (
        "randombytes(prng_root.seed, PRNG_SEED_BYTES)" in prng_c_txt
        and "shake256_inc_absorb(&ctx->ctx, prng_root.seed, PRNG_SEED_BYTES);" in prng_c_txt
        and "shake256_inc_absorb(&ctx->ctx, (const unsigned char *)domain, PRNG_DOMAIN_SEP_BYTES);" in prng_c_txt
    )
    idx_commit = body_sign.find("commit(&Ecom_Eaux.E1")
    idx_hash = body_sign.find("hash_to_challenge(&sig->chall_coeff")
    idx_sk = body_sign.find("compute_challenge_ideal_signature(")
    checks["source_protocols_sign_computes_commitment_before_reading_m_or_sk"] = (
        0 < idx_commit < idx_hash < idx_sk
    )

    measurements: dict[str, dict] = {"levels": {}}

    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)
        driver_path = td / "driver_sq26.c"
        driver_path.write_text(DRIVER_C, encoding="utf-8")

        hedged_ref = td / "hedged_ref"
        shutil.copytree(REF, hedged_ref)
        apply_hedged_patch(hedged_ref)

        build_specs = [
            ("p324_3", td / "p324_3.so", None),
            ("p500_27", td / "p500_27.so", None),
            ("p664_17", td / "p664_17.so", None),
            ("p324_3", td / "p324_3_hedged.so", hedged_ref),
        ]
        procs = []
        for param, out_so, override in build_specs:
            cmd = make_compile_cmd(param, out_so, driver_path, override)
            procs.append((out_so.name, subprocess.Popen(cmd, cwd=SCHEME, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)))
        for label, proc in procs:
            out, err = proc.communicate()
            if proc.returncode != 0:
                raise RuntimeError(f"build failed for {label}:\n{out}\n{err}")

        # 2. All-level public offline commitment-collision detection
        keygen_seed = bytes((11 + 19 * i) & 255 for i in range(48))
        sign_seed_repeat = bytes((37 + 53 * i) & 255 for i in range(48))
        sign_seed_fresh = bytes((101 + 71 * i) & 255 for i in range(48))

        for level, params in LEVELS.items():
            so_path = td / f"{level}.so"
            lib = load_lib(so_path)
            meta = lib.nist_sig_get_api().contents
            pk_len, sk_len, sig_len = int(meta.pk), int(meta.sk), int(meta.sig)
            fp2_bytes = params["fp2_bytes"]
            chl_bytes = params["chl_bytes"]

            if lib.nist_sig_seed(cbuf(keygen_seed)) != 0:
                raise RuntimeError(f"{level}: keygen seed failed")
            pk_buf, sk_buf = cbuf(pk_len), cbuf(sk_len)
            if lib.nist_sig_keypair(pk_buf, sk_buf) != 0:
                raise RuntimeError(f"{level}: keypair failed")
            pk_bytes = bytes(pk_buf)

            def sign_with_seed(seed: bytes, msg: bytes, sign_lib=lib) -> bytes:
                if sign_lib.nist_sig_seed(cbuf(seed)) != 0:
                    raise RuntimeError(f"{level}: sign seed failed")
                sm = cbuf(sig_len + len(msg))
                smlen = ctypes.c_uint64()
                if sign_lib.nist_sig_sign(sm, ctypes.byref(smlen), cbuf(msg), len(msg), sk_buf) != 0:
                    raise RuntimeError(f"{level}: sign failed")
                return bytes(sm[: smlen.value])

            def verify_sm(sm_bytes: bytes) -> bool:
                m_out = cbuf(len(sm_bytes))
                mlen = ctypes.c_uint64()
                rc = lib.nist_sig_open(m_out, ctypes.byref(mlen), cbuf(sm_bytes), len(sm_bytes), cbuf(pk_bytes))
                return rc == 0 and bytes(m_out[: mlen.value]) in (MSG_1, MSG_2)

            def public_ecom(sig_only: bytes) -> tuple[bool, bytes, bytes]:
                ecom_buf = cbuf(fp2_bytes)
                chl_buf = cbuf(chl_bytes)
                ok = lib.sq26_public_reconstruct_ecom(cbuf(pk_bytes), cbuf(sig_only), ecom_buf, chl_buf)
                return ok == 1, bytes(ecom_buf), bytes(chl_buf)

            sm1 = sign_with_seed(sign_seed_repeat, MSG_1)
            sm1_again = sign_with_seed(sign_seed_repeat, MSG_1)
            sm2 = sign_with_seed(sign_seed_repeat, MSG_2)
            sm_fresh = sign_with_seed(sign_seed_fresh, MSG_2)

            sig1, sig2, sig_fresh = sm1[:sig_len], sm2[:sig_len], sm_fresh[:sig_len]
            ok1, ecom1, chl1 = public_ecom(sig1)
            ok2, ecom2, chl2 = public_ecom(sig2)
            okf, ecom_fresh, chlf = public_ecom(sig_fresh)

            exp_chl1 = hashlib.shake_256(b"SQI" + pk_bytes + ecom1 + MSG_1).digest(chl_bytes)
            exp_chl2 = hashlib.shake_256(b"SQI" + pk_bytes + ecom2 + MSG_2).digest(chl_bytes)
            exp_chlf = hashlib.shake_256(b"SQI" + pk_bytes + ecom_fresh + MSG_2).digest(chl_bytes)

            checks[f"{level}_both_repeated_seed_signatures_verify_and_differ"] = (
                verify_sm(sm1) and verify_sm(sm2) and verify_sm(sm_fresh) and sig1 != sig2 and chl1 != chl2
                and sm1 == sm1_again
            )
            checks[f"{level}_public_verification_reconstructs_identical_A_Ecom"] = (
                ok1 and ok2 and ecom1 == ecom2 and chl1 == exp_chl1 and chl2 == exp_chl2
            )
            checks[f"{level}_fresh_seed_same_message_control_reconstructs_distinct_A_Ecom"] = (
                okf and sig_fresh != sig2 and ecom_fresh != ecom2 and chlf == exp_chlf
            )

            measurements["levels"][level] = {
                "pk_bytes": pk_len,
                "sig_bytes": sig_len,
                "A_Ecom_bytes": fp2_bytes,
                "repeated_seed_A_Ecom_sha256": hashlib.sha256(ecom1).hexdigest(),
                "fresh_seed_A_Ecom_sha256": hashlib.sha256(ecom_fresh).hexdigest(),
                "chl1_hex": chl1.hex(),
                "chl2_hex": chl2.hex(),
                "same_seed_same_message_deterministic_match": sm1 == sm1_again,
                "fresh_seed_same_message_A_Ecom_differs": ecom_fresh != ecom2,
            }

            if level == "p324_3":
                # Hedged p324_3 control (temporary source patch) checked against the unmodified p324_3 verifier.
                lib_hedged = load_lib(td / "p324_3_hedged.so")
                sm_h1 = sign_with_seed(sign_seed_repeat, MSG_1, sign_lib=lib_hedged)
                sm_h2 = sign_with_seed(sign_seed_repeat, MSG_2, sign_lib=lib_hedged)
                sm_h1_again = sign_with_seed(sign_seed_repeat, MSG_1, sign_lib=lib_hedged)
                ok_h1, ecom_h1, chl_h1 = public_ecom(sm_h1[:sig_len])
                ok_h2, ecom_h2, chl_h2 = public_ecom(sm_h2[:sig_len])
                checks["p324_3_hedged_control_verifies_under_unmodified_verifier_and_separates_A_Ecom"] = (
                    verify_sm(sm_h1)
                    and verify_sm(sm_h2)
                    and ok_h1
                    and ok_h2
                    and ecom_h1 != ecom_h2
                    and chl_h1 != chl_h2
                    and sm_h1 == sm_h1_again
                )
                measurements["hedged_control_p324_3"] = {
                    "msg1_A_Ecom_sha256": hashlib.sha256(ecom_h1).hexdigest(),
                    "msg2_A_Ecom_sha256": hashlib.sha256(ecom_h2).hexdigest(),
                    "same_message_deterministic_match": sm_h1 == sm_h1_again,
                }


    all_ok = bool(checks) and all(checks.values())
    result.update(
        status="PASS" if all_ok else "FAIL",
        checks=checks,
        measurements=measurements,
        limitations=[
            "Lemma 8.1.2 is checked as specification text/context only; no public-only OneEnd extractor is executed, and endomorphism-ring consequences remain an untested lead.",
            "Seed repetition is controlled deterministic DRBG replay through nist_sig_seed, not an observed external randombytes malfunction.",
            "Only Reference libraries are built; broadwell and arm64 share the five pinned files byte-for-byte.",
            "The hedged control is a temporary source patch that changes deterministic signing and KAT outputs.",
        ],
    )

    rendered = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
