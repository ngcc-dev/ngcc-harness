#!/usr/bin/env python3
"""SQIsign-18: Section 4.5 verification algorithms as printed reject 100% of honest signatures.

Independently verifies four printed errata in Section 4.5 of the Round-3
specification (Algorithms 4.118, 4.119, 4.131, and 4.128, reached from
Algorithm 3.24 line 12 DimTwoKaniIsogeny) against the pinned specification
PDF and submitted C implementation:

- E1 (Alg. 4.118 CoSymElem, physical p. 73): in all six cases, the i-scaled
  translation matrix puts t2 = i*(x^2 + z^2) on the diagonal and n2 = i*2xz
  off-diagonal; the C code (gluing.c:280-286) and elliptic-curve translation
  geometry require i*2xz on the diagonal and i*(x^2 + z^2) off-diagonal.
- E2 (Alg. 4.119 ThetaChangeOfCoordinates, lines 14-21, physical p. 74):
  rows 2 and 3 are built from G^2 instead of G^1 (gluing.c:353-383 uses
  Basis_1.g1).
- E3 (Alg. 4.131 FirstIsogeny, line 35, physical p. 80): orders[k] <- orders[k] - 1
  sits inside the `for m from 1 up to k` loop, decrementing only orders[k]
  k times rather than decrementing every orders[0..k] once (gluing.c:697,713;
  cf. Alg. 4.132 line 23).
- E4 (Alg. 4.128 Dim2StructToECCurves, lines 8-9, physical p. 78, coupled
  with Alg. 3.24 line 12, physical p. 24): E1 is built from (a' : b') and
  hashed as E'_com, whereas the C code (splitting.c:35-39, verify.c:160-163)
  maps (a' : c') to E1 = E_com.

What the script does, on unmodified pinned sources (all builds inside
tempfile.TemporaryDirectory()):

1. Pins SQIsign-spec.pdf and checks exact pdftotext anchors for all four
   errata and Algorithm 3.24 / 4.132.
2. Pins gluing.c, splitting.c, and verify.c (and checks byte-identity across
   the broadwell and arm64 trees).
3. Runs an independent curve-geometry check of Alg. 4.118 on E0: y^2 = x^3 + x
   over F_{431^2} across all 24 ordered 4-torsion bases (6 cases x 4 bases).
4. Builds unmodified and spec-literal-switched reference libraries for all
   three parameter sets (p324_3, p500_27, p664_17), generates honest KAT
   signatures from the official NIST KAT seeds in SQIsign/kat/<param>.tsv
   (checking pk and sm SHA-256 digests against the manifest), and confirms:
   - unmodified C and switched-off control accept 100% of honest signatures;
   - enabling E1, E2, E3, E4 individually or all four combined rejects 100%.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler, make, or pdftotext).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import hashlib
import itertools
import json
import random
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
SOURCE = REF / "src"

SPEC_SHA256 = "843912e5eb3dee20288af9fc9f01c0e1f1055834d3ce87c4687795c13adfd73c"
PINNED = {
    "hd/ref/lvlx/gluing.c": "4e33062d338ed81073aaeb110326e45becc81f1499fd116480639c51cc99b2a5",
    "hd/ref/lvlx/splitting.c": "6e56d1345e01dde28b5c24e186331419902724cdadac00fa28218885fccd838e",
    "verification/ref/lvlx/verify.c": "b1f3f7ea681cd1ed25d122bcb753a215bef147c4e8756edc0da0e2c55423a665",
}

TRIALS_BY_LEVEL = {
    "p324_3": 16,
    "p500_27": 8,
    "p664_17": 4,
}


class Meta(ctypes.Structure):
    _fields_ = [
        ("abi", ctypes.c_uint32),
        ("scheme", ctypes.c_char_p),
        ("parameter", ctypes.c_char_p),
        ("implementation", ctypes.c_char_p),
        ("pk", ctypes.c_uint64),
        ("sk", ctypes.c_uint64),
        ("sig", ctypes.c_uint64),
    ]


def buf(data: bytes | int):
    if isinstance(data, int):
        return (ctypes.c_ubyte * data)()
    return (ctypes.c_ubyte * len(data)).from_buffer_copy(data)


def pdftext_page(page: int) -> str:
    res = subprocess.run(
        ["pdftotext", "-layout", "-f", str(page), "-l", str(page), str(SPEC), "-"],
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout


def norm_ws(text: str) -> str:
    return (
        re.sub(r"[\s\x00-\x1f]+", "", text)
        .replace("\u2019", "'")
        .replace("\u2032", "'")
        .replace("\u2212", "-")
    )


def check_spec_text() -> dict[str, bool]:
    p24 = norm_ws(pdftext_page(24))
    p73 = norm_ws(pdftext_page(73))
    p74 = norm_ws(pdftext_page(74))
    p78 = norm_ws(pdftext_page(78))
    p80 = norm_ws(pdftext_page(80))
    p81 = norm_ws(pdftext_page(81))

    # E1: Alg 4.118 defines t2 <- i*s2, n2 <- i*m2 in all 6 cases and places t2 on diagonal
    e1_defs = len(re.findall(r"s2←x2\+z2;m2←x[PQ]·z[PQ];m2←m2\+m2;t2←i·s2;n2←i·m2", p73))
    e1_mats_pos = p73.count("t2-n2")
    e1_mats_neg = p73.count("-t2n2")
    e1_mats_bot_pos = p73.count("n2-t2")
    e1_mats_bot_neg = p73.count("-n2t2")

    # E2: Alg 4.119 lines 14-21 use G^2 (printed as M2,0 <- M0,0 * G20,0 + M0,2 * G21,0, etc.)
    e2_lines = [
        "14:M2,0←M0,0·G20,0+M0,2·G21,0",
        "15:M2,1←M0,1·G20,0+M0,3·G21,0",
        "16:M2,2←M0,0·G20,1-M0,2·G20,0",
        "17:M2,3←M0,1·G20,1-M0,3·G20,0",
        "18:M3,0←M1,0·G20,0+M1,2·G21,0",
        "19:M3,1←M1,1·G20,0+M1,3·G21,0",
        "20:M3,2←M1,0·G20,1-M1,2·G20,0",
        "21:M3,3←M1,1·G20,1-M1,3·G20,0",
    ]

    return {
        "spec_sha256_pinned": hashlib.sha256(SPEC.read_bytes()).hexdigest() == SPEC_SHA256,
        "spec_e1_alg_4_118_prints_t2_diagonal_n2_off_diagonal_all_6_cases": (
            "Algorithm4.118CoSymElem" in p73
            and e1_defs == 6
            and e1_mats_pos == 3
            and e1_mats_neg == 3
            and e1_mats_bot_pos == 3
            and e1_mats_bot_neg == 3
        ),
        "spec_e2_alg_4_119_lines_14_21_use_G2_not_G1": (
            "Algorithm4.119ThetaChangeOfCoordinates" in p74
            and all(tok in p74 for tok in e2_lines)
        ),
        "spec_e3_alg_4_131_line_35_decrements_orders_k_inside_m_loop": (
            "Algorithm4.131FirstIsogeny" in p80
            and "29:formfrom1uptokdo" in p80
            and "34:strat_pts[m]←(K1,K2)" in p80
            and "35:orders[k]←orders[k]-1" in p80
            and "Algorithm4.132Isogeny22Chain" in p81
            and "23:orders←[r-1|r∈orders]" in p81
        ),
        "spec_e4_alg_4_128_returns_ab_as_E1_and_alg_3_24_hashes_first_curve": (
            "Algorithm4.128Dim2StructToECCurves" in p78
            and "8:E1,N1←ThetaToMontgomery(a',b')" in p78
            and "9:E2,N2←ThetaToMontgomery(a',c')" in p78
            and "10:returnE1,E2,N1,N2" in p78
            and "Algorithm3.24SQIsign.Verify" in p24
            and "12:Ecom,E,,valid←DimTwoKaniIsogeny(" in p24
            and "13:chl←HASHλ(pk,Ecom,msg)" in p24
        ),
    }


def check_c_sources(texts: dict[str, str]) -> dict[str, bool]:
    gluing = texts["hd/ref/lvlx/gluing.c"]
    splitting = texts["hd/ref/lvlx/splitting.c"]
    verify = texts["verification/ref/lvlx/verify.c"]

    i_row3 = gluing.index("    // Compute the third row")
    i_realign = gluing.index("    // scalar realignement:")
    rows34 = gluing[i_row3:i_realign]

    return {
        "c_e1_gluing_uses_r2_diagonal_r1_off_diagonal": (
            "fp2_add(&r1, &s1, &s2);           // r1 = x2^2 +z2^2" in gluing
            and "fp2_add(&r2, &r2, &r2); // r2 = 2x2z2" in gluing
            and "fp2_mul_by_i(&basis->g3.s00, &r2, flg1);" in gluing
            and "fp2_mul_by_i(&basis->g3.s01, &r1, flg2);" in gluing
            and "fp2_mul_by_i(&basis->g3.s10, &r1, flg1);" in gluing
        ),
        "c_e2_gluing_rows_2_3_use_Basis_1_g1": (
            rows34.count("Basis_1.g1.") == 16 and "Basis_1.g2." not in rows34
        ),
        "c_e3_gluing_decrements_todo_0_and_each_todo_j_once": (
            "--todo[0];" in gluing and "--todo[j];" in gluing
        ),
        "c_e4_splitting_and_verify_select_xz_as_E1_Ecom": (
            "fp2_copy(&res->P2.x, &P->x);\n    fp2_copy(&res->P2.z, &P->y);" in splitting
            and "fp2_copy(&res->P1.x, &P->x);\n    fp2_copy(&res->P1.z, &P->z);" in splitting
            and "ec_copy_curve(E_com, &codomain.E1);" in verify
        ),
        "additional_implementations_share_hd_and_verify_sources": all(
            (PACKAGE / "Additional_Implementations" / tree / "src" / rel).read_bytes()
            == (SOURCE / rel).read_bytes()
            for tree in ("broadwell", "arm64")
            for rel in PINNED
        ),
    }


def e1_geometry_check() -> tuple[dict[str, bool], dict]:
    """Independent curve-level check of Alg. 4.118 on E0: y^2 = x^3 + x over F_{431^2}."""
    p = 431

    class F:
        __slots__ = ("a", "b")

        def __init__(self, a: int, b: int = 0):
            self.a = a % p
            self.b = b % p

        def __add__(self, o):
            o = o if isinstance(o, F) else F(o)
            return F(self.a + o.a, self.b + o.b)

        __radd__ = __add__

        def __neg__(self):
            return F(-self.a, -self.b)

        def __sub__(self, o):
            return self + (-(o if isinstance(o, F) else F(o)))

        def __mul__(self, o):
            o = o if isinstance(o, F) else F(o)
            return F(self.a * o.a - self.b * o.b, self.a * o.b + self.b * o.a)

        __rmul__ = __mul__

        def inv(self):
            n = pow(self.a * self.a + self.b * self.b, p - 2, p)
            return F(self.a * n, -self.b * n)

        def __eq__(self, o):
            o = o if isinstance(o, F) else F(o)
            return self.a == o.a and self.b == o.b

        def __hash__(self):
            return hash((self.a, self.b))

        def iszero(self) -> bool:
            return self.a == 0 and self.b == 0

    I = F(0, 1)

    def xdbl(x: F):
        d = 4 * x * (x * x + 1)
        return None if d.iszero() else (x * x - 1) * (x * x - 1) * d.inv()

    two_tors = [F(0), I, -I]
    xs = {t: [] for t in two_tors}
    for a in range(p):
        for b in range(p):
            x = F(a, b)
            d = xdbl(x)
            if d is not None and d in xs:
                xs[d].append(x)
    assert all(len(v) == 2 for v in xs.values())

    def translate(x: F, t: F) -> F:
        return x.inv() if t.iszero() else (t * x - 1) * (x - t).inv()

    def mob(g, x: F):
        (a, b), (c, d) = g
        den = c * x + d
        return None if den.iszero() else (a * x + b) * den.inv()

    def cosym(P, Q, swap: bool):
        xP, zP = P
        xQ, zQ = Q
        sP, sQ, tP, tQ = xP + zP, xQ + zQ, xP - zP, xQ - zQ
        tP = tP * sQ
        tQ = I * (tQ * sP)

        def pre(x: F, z: F):
            x2, z2 = x * x, z * z
            lam, s2 = x2 - z2, x2 + z2
            m2 = x * z + x * z
            t2, n2 = I * s2, I * m2
            if swap:
                t2, n2 = n2, t2
            return lam, s2, m2, t2, n2

        if xP == zP:
            lam, s2, m2, t2, n2 = pre(xQ, zQ)
            return 1, [[F(0), lam], [lam, F(0)]], [[s2, -m2], [m2, -s2]], [[t2, -n2], [n2, -t2]]
        if xP == -zP:
            lam, s2, m2, t2, n2 = pre(xQ, zQ)
            return 2, [[F(0), -lam], [-lam, F(0)]], [[s2, -m2], [m2, -s2]], [[-t2, n2], [-n2, t2]]
        if xQ == zQ:
            lam, s2, m2, t2, n2 = pre(xP, zP)
            return 3, [[s2, -m2], [m2, -s2]], [[F(0), lam], [lam, F(0)]], [[-t2, n2], [-n2, t2]]
        if xQ == -zQ:
            lam, s2, m2, t2, n2 = pre(xP, zP)
            return 4, [[s2, -m2], [m2, -s2]], [[F(0), -lam], [-lam, F(0)]], [[t2, -n2], [n2, -t2]]
        if tQ == -tP:
            lam, s2, m2, t2, n2 = pre(xP, zP)
            return 5, [[s2, -m2], [m2, -s2]], [[-t2, n2], [-n2, t2]], [[F(0), -lam], [-lam, F(0)]]
        if tQ == tP:
            lam, s2, m2, t2, n2 = pre(xP, zP)
            return 6, [[s2, -m2], [m2, -s2]], [[t2, -n2], [n2, -t2]], [[F(0), lam], [lam, F(0)]]
        raise RuntimeError("CoSymElem failed")

    def acts_as(g, t: F, samples: list[F]) -> bool:
        return all(mob(g, x) == translate(x, t) for x in samples)

    rng = random.Random(1)
    samples: list[F] = []
    while len(samples) < 12:
        x = F(rng.randrange(p), rng.randrange(p))
        if not x.iszero() and x not in two_tors and not (x * x - 1).iszero():
            samples.append(x)

    printed_all_ok = 0
    printed_i_slot_ok = 0
    printed_cases12_gpq_equals_trq = 0
    corrected_all_ok = 0
    total_bases = 0

    for tP, tQ in itertools.permutations(two_tors, 2):
        tPQ = next(t for t in two_tors if t not in (tP, tQ))
        for xP in xs[tP]:
            for xQ in xs[tQ]:
                total_bases += 1
                case_p, gP, gQ, gPQ = cosym((xP, F(1)), (xQ, F(1)), swap=False)
                okP, okQ, okPQ = acts_as(gP, tP, samples), acts_as(gQ, tQ, samples), acts_as(gPQ, tPQ, samples)
                if okP and okQ and okPQ:
                    printed_all_ok += 1
                i_ok = okPQ if case_p <= 4 else okQ
                if i_ok:
                    printed_i_slot_ok += 1
                if case_p in (1, 2) and acts_as(gPQ, tQ, samples):
                    printed_cases12_gpq_equals_trq += 1

                _, cP, cQ, cPQ = cosym((xP, F(1)), (xQ, F(1)), swap=True)
                if acts_as(cP, tP, samples) and acts_as(cQ, tQ, samples) and acts_as(cPQ, tPQ, samples):
                    corrected_all_ok += 1

    checks = {
        "geometry_e1_as_printed_fails_all_24_bases": (
            total_bases == 24
            and printed_all_ok == 0
            and printed_i_slot_ok == 0
            and printed_cases12_gpq_equals_trq == 8
        ),
        "geometry_e1_swapped_t2_n2_passes_all_24_bases": corrected_all_ok == 24,
    }
    meas = {
        "curve": "E0: y^2 = x^3 + x over F_{431^2}",
        "ordered_4_torsion_bases": total_bases,
        "as_printed_full_match": printed_all_ok,
        "as_printed_i_slot_match": printed_i_slot_ok,
        "as_printed_cases12_gPQ_acts_as_trQ": printed_cases12_gpq_equals_trq,
        "corrected_t2_n2_full_match": corrected_all_ok,
    }
    return checks, meas


def patch_spec_literal_tree(src_copy: Path) -> None:
    """Insert a thread-safe per-library bitmask switch (bits 0..3 = E1..E4) on a temp copy."""
    gluing = src_copy / "src/hd/ref/lvlx/gluing.c"
    verify = src_copy / "src/verification/ref/lvlx/verify.c"

    decl = (
        "__attribute__((visibility(\"default\"))) int sqspec_errata_mask = 0;\n"
        "__attribute__((visibility(\"default\"))) void sqspec_set_mask(int m) { sqspec_errata_mask = m; }\n"
    )
    ext = "extern int sqspec_errata_mask;\n"

    gs = decl + gluing.read_text(encoding="utf-8")
    old_e1 = (
        "    fp2_mul_by_i(&basis->g3.s00, &r2, flg1);\n"
        "    fp2_mul_by_i(&basis->g3.s01, &r1, flg2);\n"
        "    fp2_mul_by_i(&basis->g3.s10, &r1, flg1);"
    )
    new_e1 = (
        "    if (sqspec_errata_mask & 1) {\n"
        "        fp2_mul_by_i(&basis->g3.s00, &r1, flg1);\n"
        "        fp2_mul_by_i(&basis->g3.s01, &r2, flg2);\n"
        "        fp2_mul_by_i(&basis->g3.s10, &r2, flg1);\n"
        "    } else {\n"
        "        fp2_mul_by_i(&basis->g3.s00, &r2, flg1);\n"
        "        fp2_mul_by_i(&basis->g3.s01, &r1, flg2);\n"
        "        fp2_mul_by_i(&basis->g3.s10, &r1, flg1);\n"
        "    }"
    )
    assert gs.count(old_e1) == 1
    gs = gs.replace(old_e1, new_e1, 1)

    old_e2 = "    // Compute the third row"
    new_e2 = (
        "    fp2_t sq00, sq01, sq10;\n"
        "    if (sqspec_errata_mask & 2) {\n"
        "        fp2_copy(&sq00, &Basis_1.g2.s00); fp2_copy(&sq01, &Basis_1.g2.s01); fp2_copy(&sq10, &Basis_1.g2.s10);\n"
        "    } else {\n"
        "        fp2_copy(&sq00, &Basis_1.g1.s00); fp2_copy(&sq01, &Basis_1.g1.s01); fp2_copy(&sq10, &Basis_1.g1.s10);\n"
        "    }\n"
        "    // Compute the third row"
    )
    assert gs.count(old_e2) == 1
    gs = gs.replace(old_e2, new_e2, 1)
    i0 = gs.index("    // Compute the third row")
    i1 = gs.index("    // scalar realignement:")
    mid = (
        gs[i0:i1]
        .replace("&Basis_1.g1.s00", "&sq00")
        .replace("&Basis_1.g1.s01", "&sq01")
        .replace("&Basis_1.g1.s10", "&sq10")
    )
    assert "Basis_1.g1" not in mid
    gs = gs[:i0] + mid + gs[i1:]

    old_e3 = "        --current;\n        return current;"
    new_e3 = (
        "        if (sqspec_errata_mask & 4) {\n"
        "            for (int j = 0; j < current; ++j) ++todo[j];\n"
        "            todo[current] -= current;\n"
        "        }\n"
        "        --current;\n"
        "        return current;"
    )
    assert gs.count(old_e3) == 1
    gs = gs.replace(old_e3, new_e3, 1)
    gluing.write_text(gs, encoding="utf-8")

    vs = ext + verify.read_text(encoding="utf-8")
    old_e4 = "        ec_copy_curve(E_com, &codomain.E1);"
    new_e4 = "        ec_copy_curve(E_com, (sqspec_errata_mask & 8) ? &codomain.E2 : &codomain.E1);"
    assert vs.count(old_e4) == 1
    verify.write_text(vs.replace(old_e4, new_e4, 1), encoding="utf-8")


def get_compile_cmd(parameter: str) -> list[str]:
    dry = subprocess.run(
        ["make", "--no-print-directory", "-n", "-B", "-C", str(SCHEME), f"lib/{parameter}.so"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    line = next(l for l in dry.stdout.splitlines() if " -shared " in l)
    return shlex.split(line)


def load_lib(path: Path, has_switch: bool):
    lib = ctypes.CDLL(str(path))
    bp = ctypes.POINTER(ctypes.c_ubyte)
    lib.nist_sig_get_api.restype = ctypes.POINTER(Meta)
    lib.nist_sig_seed.argtypes = [bp]
    lib.nist_sig_seed.restype = ctypes.c_int
    lib.nist_sig_keypair.argtypes = [bp, bp]
    lib.nist_sig_keypair.restype = ctypes.c_int
    lib.nist_sig_sign.argtypes = [bp, ctypes.POINTER(ctypes.c_uint64), bp, ctypes.c_uint64, bp]
    lib.nist_sig_sign.restype = ctypes.c_int
    lib.nist_sig_open.argtypes = [bp, ctypes.POINTER(ctypes.c_uint64), bp, ctypes.c_uint64, bp]
    lib.nist_sig_open.restype = ctypes.c_int
    if has_switch:
        lib.sqspec_set_mask.argtypes = [ctypes.c_int]
        lib.sqspec_set_mask.restype = None
    return lib


def load_kat_manifest(parameter: str, limit: int) -> list[dict]:
    rows = []
    for line in (SCHEME / "kat" / f"{parameter}.tsv").read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        cnt, seed, mlen, msg, pk_h, sk_h, smlen, sm_h = line.split("\t")
        rows.append(
            {
                "count": int(cnt),
                "seed": bytes.fromhex(seed),
                "mlen": int(mlen),
                "msg": bytes.fromhex(msg),
                "pk_sha256": pk_h,
                "sk_sha256": sk_h,
                "smlen": int(smlen),
                "sm_sha256": sm_h,
            }
        )
        if len(rows) >= limit:
            break
    return rows


def run_level(parameter: str, so_orig: Path, so_pat: Path) -> tuple[dict[str, bool], dict]:
    n = TRIALS_BY_LEVEL[parameter]
    entries = load_kat_manifest(parameter, n)
    lib_orig = load_lib(so_orig, has_switch=False)
    lib_pat = load_lib(so_pat, has_switch=True)
    meta = lib_orig.nist_sig_get_api().contents
    pk_len, sk_len, sig_len = int(meta.pk), int(meta.sk), int(meta.sig)

    kat_digest_matches = 0
    orig_accepts = 0
    modes = {
        "none_control": 0,
        "E1_printed": 1,
        "E2_printed": 2,
        "E3_printed": 4,
        "E4_printed": 8,
        "all_four_printed": 15,
    }
    mode_accepts = {k: 0 for k in modes}

    for entry in entries:
        assert lib_orig.nist_sig_seed(buf(entry["seed"])) == 0
        pk, sk = buf(pk_len), buf(sk_len)
        assert lib_orig.nist_sig_keypair(pk, sk) == 0
        msg = entry["msg"]
        sm = buf(sig_len + len(msg))
        smlen = ctypes.c_uint64()
        assert lib_orig.nist_sig_sign(sm, ctypes.byref(smlen), buf(msg), len(msg), sk) == 0

        pk_bytes = bytes(pk)
        sm_bytes = bytes(sm[: smlen.value])
        if (
            hashlib.sha256(pk_bytes).hexdigest() == entry["pk_sha256"]
            and hashlib.sha256(sm_bytes).hexdigest() == entry["sm_sha256"]
        ):
            kat_digest_matches += 1

        out = buf(len(sm_bytes))
        outlen = ctypes.c_uint64()
        if lib_orig.nist_sig_open(out, ctypes.byref(outlen), buf(sm_bytes), len(sm_bytes), buf(pk_bytes)) == 0:
            orig_accepts += 1

        for name, mask in modes.items():
            lib_pat.sqspec_set_mask(mask)
            if lib_pat.nist_sig_open(out, ctypes.byref(outlen), buf(sm_bytes), len(sm_bytes), buf(pk_bytes)) == 0:
                mode_accepts[name] += 1

    checks = {
        f"{parameter}_generated_signatures_match_nist_kat_manifest": kat_digest_matches == n,
        f"{parameter}_unmodified_and_control_accept_all_honest_kat_signatures": (
            orig_accepts == n and mode_accepts["none_control"] == n
        ),
        f"{parameter}_each_printed_erratum_and_all_four_reject_all_honest_kat_signatures": (
            mode_accepts["E1_printed"] == 0
            and mode_accepts["E2_printed"] == 0
            and mode_accepts["E3_printed"] == 0
            and mode_accepts["E4_printed"] == 0
            and mode_accepts["all_four_printed"] == 0
        ),
    }
    meas = {
        "kat_signatures_tested": n,
        "kat_manifest_sha256_matches": kat_digest_matches,
        "unmodified_accepted": orig_accepts,
        "switched_accepted": mode_accepts,
    }
    return checks, meas


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    hashes = {rel: hashlib.sha256((SOURCE / rel).read_bytes()).hexdigest() for rel in PINNED}
    texts = {rel: (SOURCE / rel).read_text(encoding="utf-8") for rel in PINNED}

    checks: dict[str, bool] = {"pinned_sources": hashes == PINNED}
    checks.update(check_c_sources(texts))

    result: dict = {
        "id": "SQIsign-18",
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
        checks.update(check_spec_text())
        geo_checks, geo_meas = e1_geometry_check()
        checks.update(geo_checks)

        measurements: dict = {"e1_curve_geometry": geo_meas, "runtime_levels": {}}
        with tempfile.TemporaryDirectory(prefix="sqisign-18-") as tmp:
            td = Path(tmp)
            src_copy = td / "Reference_Implementation"
            shutil.copytree(REF, src_copy)
            patch_spec_literal_tree(src_copy)

            build_jobs: list[tuple[str, list[str], Path]] = []
            so_paths: dict[str, tuple[Path, Path]] = {}
            for param in TRIALS_BY_LEVEL:
                cmd = get_compile_cmd(param)
                so_orig = td / f"{param}_orig.so"
                c_orig = list(cmd)
                c_orig[c_orig.index("-o") + 1] = str(so_orig)
                build_jobs.append((f"{param}_orig", c_orig, so_orig))

                so_pat = td / f"{param}_pat.so"
                c_pat = [
                    tok.replace("submission/SQIsign/Reference_Implementation", str(src_copy))
                    for tok in cmd
                ]
                c_pat[c_pat.index("-o") + 1] = str(so_pat)
                build_jobs.append((f"{param}_pat", c_pat, so_pat))
                so_paths[param] = (so_orig, so_pat)

            def do_build(job: tuple[str, list[str], Path]) -> None:
                _, cmd_line, _ = job
                comp = subprocess.run(cmd_line, cwd=SCHEME, capture_output=True, text=True)
                if comp.returncode:
                    raise RuntimeError(comp.stdout + comp.stderr)

            with concurrent.futures.ThreadPoolExecutor(max_workers=len(build_jobs)) as pool:
                list(pool.map(do_build, build_jobs))

            with concurrent.futures.ThreadPoolExecutor(max_workers=len(TRIALS_BY_LEVEL)) as pool:
                futs = {
                    param: pool.submit(run_level, param, *so_paths[param])
                    for param in TRIALS_BY_LEVEL
                }
                for param, fut in futs.items():
                    lvl_checks, lvl_meas = fut.result()
                    checks.update(lvl_checks)
                    measurements["runtime_levels"][param] = lvl_meas

        total_tested = sum(TRIALS_BY_LEVEL.values())
        result.update(
            status="PASS" if all(checks.values()) else "FAIL",
            checks=checks,
            measurements=measurements,
            evidence=(
                "Pinned pdftotext inspection confirms all four printed Section 4.5 errata "
                "(Alg. 4.118 CoSymElem, Alg. 4.119 lines 14-21, Alg. 4.131 line 35, and Alg. 4.128 lines 8-9 "
                "with Alg. 3.24 line 12). Independent curve geometry on E0 over F_{431^2} confirms Alg. 4.118 "
                "fails all 24 ordered 4-torsion bases as printed and passes 24/24 with t2/n2 exchanged. Across "
                f"{total_tested} NIST KAT-verified signatures (16 p324_3, 8 p500_27, 4 p664_17), the unmodified "
                "reference C verifier and switched-off control accept 100%, while switching in E1, E2, E3, E4 "
                "individually or all four combined rejects 100% (0 accepted)."
            ),
            limitations=[
                "The submitted C implementation (Reference, broadwell, and arm64 trees) and NIST KATs already use the corrected formulas; only an independent implementation transcribed from the printed Section 4.5 text is affected.",
                "All four errata fail closed on honest signatures; no false acceptance, forgery, or key recovery occurs.",
                "KeyGen and Sign call sites of DimTwoKaniIsogeny (Alg. 3.21 and Alg. 4.150) were verified by specification reading rather than a separate text-transcribed signer.",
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
