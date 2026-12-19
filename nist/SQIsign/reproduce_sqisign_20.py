#!/usr/bin/env python3
"""SQIsign-20: TorsionBasisToHint (Alg. 3.11 / 4.94) prints the wrong hint order Hint_{e-eh} instead of Hint_{eh}.

Independently verifies that Section 3.4.3 Algorithm 3.11 (physical p. 21) and
Algorithm 4.94's output declaration (physical p. 59) state that
TorsionBasisToHint(E, e, eh) returns Hint_{e-eh} decoding to
([2^eh]P, [2^eh]Q) of E[2^(e-eh)], whereas for eh > 0 the algorithm body
(Alg. 4.94 lines 21-26), Section 4.4.2 prose (p. 58), Section 3.1.3 types
(p. 17), Algorithm 3.9 (p. 20), Algorithm 3.23/3.24 (p. 24), and the submitted
C code (ec.h, basis.c, sign.c, verify.c) all construct and decode the hint at
order 2^eh as ([2^(e-eh)]P, [2^(e-eh)]Q).

Because Algorithm 4.94's body and Algorithm 3.24's explicit decode-order call
sites are both correct, a full-algorithm implementer still interoperates and
no security or interoperability failure occurs (Informational / Confirmed /
Design).

What the script does, on unmodified pinned sources (all builds inside
tempfile.TemporaryDirectory()):

1. Pins SQIsign-spec.pdf and checks exact pdftotext anchors across pages 17,
   20, 21, 24, 58, and 59 (both the misprinted Hint_{e-eh} interface/prose and
   the correct Alg. 4.94 body and Alg. 3.24 explicit decode order).
2. Pins ec.h, basis.c, sign.c, verify.c, and keygen.c (and verifies byte-
   identity across Reference_Implementation, broadwell, and arm64).
3. Builds a temporary C driver against unmodified Reference_Implementation
   p324_3 and tests 32 deterministic honest public-key curves:
   - caller / Alg. 4.94 body reading (decode at 2^eh == [2^(e-eh)]B): 32/32;
   - literal Alg. 3.11 prose reading (decode at 2^(e-eh) == [2^eh]B): fails
     on roughly half the curves because Alg. 4.94 adapts sign at 2^eh;
   - eh = 0 control (KeyGen Alg. 3.22 convention, decode at 2^e == B): 32/32.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler, make, or pdftotext).
"""

from __future__ import annotations

import argparse
import hashlib
import json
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
SOURCE = PACKAGE / "Reference_Implementation/src"

SPEC_SHA256 = "843912e5eb3dee20288af9fc9f01c0e1f1055834d3ce87c4687795c13adfd73c"
PINNED = {
    "ec/ref/include/ec.h": "b152e9c7778a9209e6ef48afeef487369239ecf47792cc26d95034a0e509710c",
    "ec/ref/lvlx/basis.c": "d3741b10f3aa2660226c302db034f583e7f10775ec31370eb381657048ff9989",
    "signature/ref/lvlx/sign.c": "bd85afe08014ce00bd2f839257735eb9c302bd2271044b644b06588474a21dd8",
    "verification/ref/lvlx/verify.c": "b1f3f7ea681cd1ed25d122bcb753a215bef147c4e8756edc0da0e2c55423a665",
    "signature/ref/lvlx/keygen.c": "79641c9808023a241303478f04cf91d581b07c5d187b4633c2f4b0ca7606b77c",
}

CURVES_TESTED = 32

DRIVER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ec.h>
#include <verification.h>
#include <encoded_sizes.h>
#include <api.h>

void randombytes_init(unsigned char *entropy_input,
                      unsigned char *personalization_string,
                      int security_strength);

static void mul2k(ec_basis_t *o, const ec_basis_t *B, int k, ec_curve_t *E) {
    ec_dbl_iter(&o->P, k, &B->P, E);
    ec_dbl_iter(&o->Q, k, &B->Q, E);
    ec_dbl_iter(&o->PmQ, k, &B->PmQ, E);
}

static int cmp_basis(const ec_basis_t *a, const ec_basis_t *b) {
    return (ec_is_equal(&a->P, &b->P) ? 1 : 0)
         | (ec_is_equal(&a->Q, &b->Q) ? 2 : 0)
         | (ec_is_equal(&a->PmQ, &b->PmQ) ? 4 : 0);
}

int main(int argc, char **argv) {
    int N = argc > 1 ? atoi(argv[1]) : 32;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++)
        seed[i] = (unsigned char)(11 + 19 * i);
    randombytes_init(seed, NULL, 256);

    const int e = TORSION_EVEN_POWER;
    const int eh = RESPONSE_BITS + HD_EXTRA_TORSION;
    int caller_full = 0, lit_pq = 0, lit_full = 0, ctl0_full = 0;
    int ok_caller = 0, ok_lit = 0, ok_ctl0 = 0;
    unsigned char pk_bytes[CRYPTO_PUBLICKEYBYTES], sk_bytes[CRYPTO_SECRETKEYBYTES];

    for (int i = 0; i < N; i++) {
        if (crypto_sign_keypair(pk_bytes, sk_bytes) != 0)
            return 2;
        public_key_t pk;
        public_key_from_bytes(&pk, pk_bytes);
        ec_curve_t E = pk.curve;
        ec_normalize_curve_and_A24(&E);
        ec_basis_t B, D, R;

        uint8_t hint = ec_curve_to_basis_2f_to_hint(&B, &E, e, eh);

        /* (1) Caller / Alg. 4.94 body reading: decode at order 2^eh == [2^(e-eh)]B */
        ec_curve_t E1 = E;
        ok_caller += ec_curve_to_basis_2f_from_hint(&D, &E1, eh, hint);
        mul2k(&R, &B, e - eh, &E);
        if (cmp_basis(&D, &R) == 7)
            caller_full++;

        /* (2) Literal Alg. 3.11 prose reading: decode at order 2^(e-eh) == [2^eh]B */
        ec_curve_t E2 = E;
        ok_lit += ec_curve_to_basis_2f_from_hint(&D, &E2, e - eh, hint);
        mul2k(&R, &B, eh, &E);
        int c = cmp_basis(&D, &R);
        if ((c & 3) == 3)
            lit_pq++;
        if (c == 7)
            lit_full++;

        /* (3) eh = 0 control (KeyGen Alg. 3.22): decode at order 2^e == B */
        uint8_t h0 = ec_curve_to_basis_2f_to_hint(&B, &E, e, 0);
        ec_curve_t E3 = E;
        ok_ctl0 += ec_curve_to_basis_2f_from_hint(&D, &E3, e, h0);
        if (cmp_basis(&D, &B) == 7)
            ctl0_full++;
    }
    printf("{\"e\":%d,\"eh\":%d,\"e_minus_eh\":%d,\"curves\":%d,"
           "\"caller_full\":%d,\"ok_caller\":%d,"
           "\"literal_pq\":%d,\"literal_full\":%d,\"ok_literal\":%d,"
           "\"control_eh0_full\":%d,\"ok_control_eh0\":%d}\n",
           e, eh, e - eh, N, caller_full, ok_caller, lit_pq, lit_full, ok_lit, ctl0_full, ok_ctl0);
    return 0;
}
"""


def norm_page(page: int) -> str:
    out = subprocess.run(
        ["pdftotext", "-layout", "-f", str(page), "-l", str(page), str(SPEC), "-"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return re.sub(r"\s+", "", out).replace("\u2019", "'").replace("\u2212", "-")


def check_spec() -> dict[str, bool]:
    p17 = norm_page(17)
    p20 = norm_page(20)
    p21 = norm_page(21)
    p24 = norm_page(24)
    p58 = norm_page(58)
    p59 = norm_page(59)
    return {
        "spec_sha256_pinned": hashlib.sha256(SPEC.read_bytes()).hexdigest() == SPEC_SHA256,
        "spec_alg_3_11_prints_wrong_Hint_e_minus_eh_and_order_2_pow_e_minus_eh": (
            "Algorithm3.11TorsionBasisToHint(E:ECCurve,e:Int,eh:Int):(ECBasise,Hinte-eh)" in p21
            and "returnahintthatdecodestothebasis([2eh]P,2ehQ)ofE[2e-eh]" in p21
        ),
        "spec_alg_4_94_output_declares_wrong_Hint_e_minus_eh_while_body_adapts_at_2_pow_eh": (
            "Algorithm4.94TorsionBasisToHint(A,e,eh)" in p59
            and "hint:Hinte-eh" in p59
            and "21:ifeh>0then" in p59
            and "23:T1←Ladder(RS,((A+2)/4,1),2e-eh)" in p59
            and "24:T2←Ladder(RS2,((A+2)/4,1),2e-eh)" in p59
        ),
        "spec_sec_4_4_2_prose_states_compatibility_with_TorsionBasisFromHint_eh": (
            "tobecompatiblewithacallofTorsionBasisFromHint(A,eh)" in p58
        ),
        "spec_sec_3_1_3_alg_3_9_and_alg_3_24_use_explicit_order_eh_eq_ersp_plus_2": (
            "Signature.hint_aux:AHintersp+2" in p17
            and "Signature.hint_chl:AHintersp+2" in p17
            and "Algorithm3.9SetChangeOfBasisMatrix" in p20
            and "TorsionBasisToHint(E1,f,e)" in p20
            and "TorsionBasisToHint(E2,f,e)" in p20
            and "18:Mchl,hintaux,hintchl←SetChangeOfBasisMatrix(Eaux,Echl,Baux,Bchl,ersp+2)" in p24
            and "9:Paux,Qaux,←TorsionBasisFromHint(Eaux,ersp+2,hintaux)" in p24
            and "TorsionBasisFromHint(Echl,ersp+2,hintchl)" in p24
        ),
    }


def check_sources(texts: dict[str, str]) -> dict[str, bool]:
    ec_h = texts["ec/ref/include/ec.h"]
    basis_c = texts["ec/ref/lvlx/basis.c"]
    sign_c = texts["signature/ref/lvlx/sign.c"]
    verify_c = texts["verification/ref/lvlx/verify.c"]
    keygen_c = texts["signature/ref/lvlx/keygen.c"]
    return {
        "c_ec_h_documents_e_compatible_with_from_hint_e": (
            "compatible with a call of" in ec_h
            and "ec_curve_to_basis_2f_from_hint(&B, E, e)" in ec_h
        ),
        "c_basis_c_multiplies_by_2_pow_f_minus_e_when_e_gt_0": (
            "if (e > 0) {" in basis_c
            and "ec_dbl_iter(&Q, f - e, &PQ2->Q, curve);" in basis_c
            and "ec_dbl_iter(&Q2, f - e, &P, curve);" in basis_c
        ),
        "c_sign_verify_and_keygen_match_caller_order_convention": (
            "sig->hint_chall = ec_curve_to_basis_2f_to_hint(&B_can_chall, E_chall, TORSION_EVEN_POWER, f);" in sign_c
            and "sig->hint_aux = ec_curve_to_basis_2f_to_hint(&B_aux_2_can, E_aux_2, TORSION_EVEN_POWER, f);" in sign_c
            and "assert(f == RESPONSE_BITS + HD_EXTRA_TORSION);" in sign_c
            and "ec_curve_to_basis_2f_from_hint(B_chall_can, E_chall, RESPONSE_BITS + HD_EXTRA_TORSION, sig->hint_chall)" in verify_c
            and "ec_curve_to_basis_2f_from_hint(B_aux_can, E_aux, RESPONSE_BITS + HD_EXTRA_TORSION, sig->hint_aux)" in verify_c
            and "ec_curve_to_basis_2f_to_hint(&sk->canonical_basis, &sk->curve, CHALLENGE_BITS + EC_EXTRA_TORSION, 0)" in keygen_c
        ),
        "additional_implementations_share_the_five_files": all(
            (PACKAGE / "Additional_Implementations" / tree / "src" / rel).read_bytes()
            == (SOURCE / rel).read_bytes()
            for tree in ("broadwell", "arm64")
            for rel in PINNED
        ),
    }


def run_runtime_check() -> dict:
    dry = subprocess.run(
        ["make", "--no-print-directory", "-n", "-B", "-C", str(SCHEME), "lib/p324_3.so"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    line = next(l for l in dry.stdout.splitlines() if " -shared " in l)
    toks = [
        t
        for t in shlex.split(line)
        if t not in ("-fPIC", "-shared", "-Wl,-Bsymbolic", "../api/nist_sig_shim.c", "-I../api")
    ]
    with tempfile.TemporaryDirectory(prefix="sqisign-20-") as tmp:
        td = Path(tmp)
        drv = td / "hint_order.c"
        exe = td / "hint_order"
        drv.write_text(DRIVER_C, encoding="utf-8")
        o_idx = toks.index("-o")
        toks[o_idx + 1] = str(exe)
        toks.insert(o_idx, str(drv))
        comp = subprocess.run(toks, cwd=SCHEME, capture_output=True, text=True)
        if comp.returncode:
            raise RuntimeError(comp.stdout + comp.stderr)
        run = subprocess.run([str(exe), str(CURVES_TESTED)], capture_output=True, text=True, check=True)
        return json.loads(run.stdout.strip())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    hashes = {rel: hashlib.sha256((SOURCE / rel).read_bytes()).hexdigest() for rel in PINNED}
    texts = {rel: (SOURCE / rel).read_text(encoding="utf-8") for rel in PINNED}

    checks: dict[str, bool] = {"pinned_sources": hashes == PINNED}
    checks.update(check_sources(texts))

    result: dict = {
        "id": "SQIsign-20",
        "spec_sha256": hashlib.sha256(SPEC.read_bytes()).hexdigest() if SPEC.is_file() else None,
        "source_sha256": hashes,
    }

    missing = [tool for tool in ("cc", "make", "pdftotext") if not shutil.which(tool)]
    if missing or not SPEC.is_file():
        result.update(
            status="SKIP",
            reason=f"missing prerequisites: {', '.join(missing) or 'SQIsign-spec.pdf'}",
            checks=checks,
        )
    else:
        checks.update(check_spec())
        rt = run_runtime_check()
        checks.update(
            {
                "runtime_p324_3_caller_reading_matches_all_curves": (
                    rt["e"] == 324
                    and rt["eh"] == 198
                    and rt["e_minus_eh"] == 126
                    and rt["caller_full"] == CURVES_TESTED
                    and rt["ok_caller"] == CURVES_TESTED
                ),
                "runtime_p324_3_literal_alg_3_11_reading_fails_roughly_half_the_curves": (
                    0 < rt["literal_full"] < CURVES_TESTED
                ),
                "runtime_p324_3_control_eh0_matches_all_curves": (
                    rt["control_eh0_full"] == CURVES_TESTED and rt["ok_control_eh0"] == CURVES_TESTED
                ),
            }
        )
        result.update(
            status="PASS" if all(checks.values()) else "FAIL",
            checks=checks,
            measurements={"p324_3_hint_order_runtime": rt},
            evidence=(
                "Pinned pdftotext anchors confirm that Alg. 3.11 (p. 21) and Alg. 4.94's output "
                "signature (p. 59) misprint Hint_{e-eh} and ([2^eh]P, 2^eh Q) of E[2^(e-eh)], while "
                "Alg. 4.94 lines 21-26, Section 4.4.2 prose (p. 58), Section 3.1.3 (p. 17), Alg. 3.9 "
                "(p. 20), Alg. 3.24 lines 9-10 (p. 24), and the submitted C code all adapt and decode "
                f"the hint at order 2^eh. Across {CURVES_TESTED} honest p324_3 curves (e=324, eh=198, "
                f"e-eh=126), the caller reading matches {rt['caller_full']}/{CURVES_TESTED}, the "
                f"eh=0 control matches {rt['control_eh0_full']}/{CURVES_TESTED}, and the literal "
                f"Alg. 3.11 reading matches only {rt['literal_full']}/{CURVES_TESTED}."
            ),
            limitations=[
                "Only the interface type and prose of Alg. 3.11/4.94 are inverted; Alg. 4.94's body and Alg. 3.24's explicit decode order (e_rsp + 2) are correct, so an implementer following the algorithms still interoperates.",
                "Runtime hint decoding is executed at p324_3; p500_27 and p664_17 compile the same shared basis.c and verify.c sources.",
            ],
        )

    rendered = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return {"PASS": 0, "SKIP": 77}.get(result["status"], 1)


if __name__ == "__main__":
    sys.exit(main())
