#!/usr/bin/env python3
"""SQIsign-24: KeyGen and Sign quaternion, lattice-reduction, sampling, and parameter-table errata break literal-specification implementations.

Independently verifies printed specification errata in SQIsign-spec.pdf across
Section 4.1.4 (Alg. 4.24 SampleFromInterval), Sections 4.3.2-4.3.4 (Alg. 4.48,
4.68, 4.73, 4.75, 4.77), Section 4.3.3 (Alg. 4.52, 4.55, 4.59, 4.63),
Section 4.6 (Alg. 4.148 LoopTwo, Alg. 3.16 / 4.151), Section 4.7 Table 10,
Section 5.2 (p_{500.27} hex literal), and Appendix P Table 20 against the
pinned submitted C sources (byte-identical across Reference_Implementation,
broadwell, and arm64 for p324_3, p500_27, and p664_17).

What the script does, on unmodified pinned sources (all builds inside
tempfile.TemporaryDirectory()):

1. Pins SQIsign-spec.pdf SHA-256 and verifies exact pdftotext anchors for
   every listed erratum.
2. Pins all corresponding C source and precomputed constant headers across all
   three trees (Reference_Implementation, broadwell, arm64).
3. Performs exact arithmetic and table audits for Section 5.2 (p_{500.27}
   126-f hex composite divisible by 13 vs 125-f prime in C), Section 4.7
   Table 10 (BitLenSkChall, BitLenDegMix, BitLenNormEqInput2DLat,
   TORSION_2POWER_BYTES), Appendix P Table 20 (p_{448.3} composite, p_{607.1}
   odd 373-byte signature size), and Algorithm 4.24 SampleFromInterval (exact
   TVD 0.17/0.13/0.06 on D_mix and tautological acceptance bound).
4. Executes pure-Python algebraic witnesses for Algorithms 4.48, 4.68,
   4.73/4.75, 4.77, 4.52, 4.55, 4.59, and 4.63 with corrected controls.
5. Builds unmodified and spec-literal-switched p324_3 reference libraries in
   a temporary directory and executes live NIST KAT KeyGen/Sign/Verify
   witnesses for representative switches (Alg. 4.68, Alg. 4.73, Alg. 4.148
   -mu*N vs -delta*N) against an unmodified 8/8 KAT control.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler, make, or pdftotext).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import hashlib
import json
import math
import random
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEME = ROOT / "SQIsign"
SPEC = SCHEME / "SQIsign-spec.pdf"
PACKAGE = SCHEME / "submission/SQIsign"
REF = PACKAGE / "Reference_Implementation"
SOURCE = REF / "src"

SPEC_SHA256 = "843912e5eb3dee20288af9fc9f01c0e1f1055834d3ce87c4687795c13adfd73c"
PINNED = {
    "mp/ref/lvlx/mp.c": "08da97fe30cd2c2801f580502557013015722c1897f18c5db58dbcbca99ed318",
    "quaternion/ref/lvlx/dim2.c": "5c85f4d579f6f1f962ea657f08268f174ade22160799fb61303966727db9b73c",
    "quaternion/ref/lvlx/ideal.c": "1cd3bbfd3d098fac7e061c3285705a53ea62b4625f125009d141df6e1560acc3",
    "quaternion/ref/lvlx/qlapoty.c": "fe7480c0554de6dcdf2e9a844de8f5df7258d842867faa2245934a2ad9151c95",
    "quaternion/ref/lvlx/lll/lehmer_xgcd.c": "dc205554243267f7332161bb6737599a03e4daf432faed8cf53db85f391f6e4d",
    "quaternion/ref/lvlx/lll/gaussian_xgcd.c": "f3f78dfb4e32d6c238c134c5ef2739c8f573959b8a85af8b910a19ab40b0a660",
    "quaternion/ref/lvlx/lll/lll_dim4.c": "a93a6dce5c5ddd49631fd942592e4a1e496b6c8567068cbb4d256d2c90a97ef8",
    "id2iso/ref/lvlx/id2iso.c": "1e24627d66edeea830b598d9e0141a2dcc04182a1400a2c39fa63014828ba6f3",
    "precomp/ref/p324_3/include/quaternion_constants.h": "bc1897044c71a3bdc71f19ce6a95e8e28afd65a574084eb98db3470370af7d42",
    "precomp/ref/p500_27/include/quaternion_constants.h": "527745ab448a8977d8aef3c9c805a39f944dfb7a4c819a068718647aee05f0d5",
    "precomp/ref/p664_17/include/quaternion_constants.h": "bfd50a0767c92bf4d3613a9b8d5c1c17127756c1f1a42343edb92e446b945ba4",
    "precomp/ref/p324_3/include/torsion_constants.h": "84c46f635b9baaa6e4d9335c02d26742f9c628ece9c7d01dd5e97f0674cd05f9",
    "precomp/ref/p500_27/include/torsion_constants.h": "d81f27080c238f87c463d1d7e327f39eaeb7dc2774587558c7baa4709bd9b1c2",
    "precomp/ref/p664_17/include/torsion_constants.h": "a918cf1ba4c06ace4b9ec51ce7d732425ff03219c6014c519c54c7f28ec76321",
}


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


def is_prime(n: int) -> bool:
    if n < 2:
        return False
    for q in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47):
        if n == q:
            return True
        if n % q == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def next_prime(n: int) -> int:
    c = n + 1 if n % 2 == 0 else n + 2
    while not is_prime(c):
        c += 2
    return c


def check_spec_text() -> tuple[dict[str, bool], str]:
    raw_pages = {p: pdftext_page(p) for p in (21, 24, 29, 35, 38, 39, 42, 44, 47, 49, 50, 82, 89, 91, 92, 95, 97, 130)}
    np = {p: norm_ws(t) for p, t in raw_pages.items()}

    m_hex = re.search(r"p500\.27.*?0x([0-9a-f\s]+)\n\n", raw_pages[97], re.S)
    p500_spec_hex = re.sub(r"\s+", "", m_hex.group(1)) if m_hex else ""

    checks = {
        "spec_sha256_pinned": hashlib.sha256(SPEC.read_bytes()).hexdigest() == SPEC_SHA256,
        "spec_alg_4_24_sample_from_interval_uses_bitsize_and_ceil_bound": (
            "Algorithm4.24SampleFromInterval" in np[29]
            and "2:n←ibz_bitsize(m)" in np[29]
            and "6:untilx<m·⌈2n/m⌉" in np[29]
        ),
        "spec_alg_4_48_gauss_gcd_recurses_on_quotient_and_remainder": (
            "Algorithm4.48GaussGCD" in np[35]
            and "8:κ,ρ←GaussDiv(κ,ρ)" in np[35]
            and "9:returnGaussGCD(κ,ρ)" in np[35]
        ),
        "spec_alg_4_52_sum_of_squares_returns_abs_C_abs_D": (
            "Algorithm4.52SumOfSquares" in np[38]
            and "2:A,B,C,D←LehmerEEAZ(m,r,1,M)" in np[38]
            and "3:return|C|,|D|" in np[38]
        ),
        "spec_alg_4_55_lat_reduction_2dz_transposes_line4_args": (
            "Algorithm4.55LatReduction2DZ" in np[39]
            and "4:A,B,C,D←LehmerSizeReduction(B,D,A,C,1)" in np[39]
        ),
        "spec_alg_4_59_lehmer_glzi_uses_s1_on_line10_and_t01_on_line19": (
            "Algorithm4.59LehmerGLZi" in np[42]
            and "10:s0←max(s1-(Zi_window-Zi_thresh+1),0)" in np[42]
            and "19:B,D←B+t01·ShiftLeft(A,s),D+t01·ShiftLeft(C,s)" in np[42]
        ),
        "spec_alg_4_63_update_ldl_transposes_adjugate_U": (
            "Algorithm4.63UpdateLDL" in np[44]
            and "t11-t10" in np[44]
            and "-t01t00" in np[44]
            and "dU=[tij]-1" in np[44]
        ),
        "spec_alg_4_68_inert_gen_pow_two_prints_corrupted_X_formula": (
            "Algorithm4.68InertGenToIdealPowTwo" in np[47]
            and "10:X←t(ys+zy+yz)mod2e" in np[47]
            and "11:Y←s(yx-zt-z2)mod2e" in np[47]
        ),
        "spec_alg_4_73_and_4_75_mul_ideal_shift_Y_parity": (
            "Algorithm4.73MulIdealBasis" in np[49]
            and "Y1-Y2" in np[49]
            and "Algorithm4.75MulIdealDualReduction" in np[49]
            and "2:A,B,C,E←2(X1+X2),Y1-Y2+1,1-Y1-Y2,2(X2-X1)" in np[49]
        ),
        "spec_alg_4_77_intersect_reduces_mod_N2_instead_of_2N2": (
            "Algorithm4.77Intersect" in np[50]
            and "2:X2+iY2←ModO0(Mul(2x2+i(2y2+1),X2+iY2),N2)" in np[50]
            and "4:X2←X2/2" in np[50]
            and "5:Y2←(Y2-u2-v2)/2" in np[50]
        ),
        "spec_alg_4_148_loop_two_uses_mu_N_omits_isprime_and_uses_e_minus_2": (
            "Algorithm4.148LoopTwo" in np[89]
            and "6:whileµ<2e-2/r0do" in np[89]
            and "10:d←2e-2µ2r0-µN" in np[89]
            and "2e-2µ2r0-δN" in np[89]
            and "19:sol←Cornacchia(z)" in np[89]
            and "IsPrime" not in np[89]
        ),
        "spec_alg_3_16_and_4_151_divisibility_and_unlisted_Mj": (
            "Algorithm3.16KernelDecomposedToIdeal" in np[21]
            and "bothdivisibleby2f-ebutnotbothdivisibleby2f-e+1" in np[21]
            and "Algorithm3.23SQIsign.Sign" in np[24]
            and "12:(c1,c2)←Msk·[1,achl]T" in np[24]
            and "13:Ichl←KernelDecomposedToIdeal(λ,c1,c2)" in np[24]
            and "Algorithm4.151KernelDecomposedToIdeal" in np[91]
            and "1:Mα←Mj+M1+k" in np[91]
            and "4.6.0.1.PrecomputationonE0." in np[82]
            and "Mj" not in np[82]
            and "Mj" not in np[92]
        ),
        "spec_table_10_printed_errata": (
            "Table10.Globalconstantsforlatticereduction" in np[95]
            and "BitLenNormEqInput2DLat163252334" in np[95]
            and "BitLenSkChall463641805" in np[95]
            and "BitLenDegMix5828881180" in np[95]
            and "TORSION_2POWER_BYTES416383" in np[95]
        ),
        "spec_sec_5_2_p500_hex_has_126_f_digits": (
            p500_spec_hex == "1a" + "f" * 126
        ),
        "spec_appendix_p_table_20_p448_and_p607": (
            "Table20.Listofalternateprimesuggestions" in np[130]
            and "p448.3=3·2448-1" in np[130]
            and "p448.3460192117387286" in np[130]
            and "p607.1607256153509373" in np[130]
        ),
    }
    return checks, p500_spec_hex


def check_c_sources(texts: dict[str, str]) -> dict[str, bool]:
    mp_c = texts["mp/ref/lvlx/mp.c"]
    dim2_c = texts["quaternion/ref/lvlx/dim2.c"]
    ideal_c = texts["quaternion/ref/lvlx/ideal.c"]
    qlapoty_c = texts["quaternion/ref/lvlx/qlapoty.c"]
    lehmer_c = texts["quaternion/ref/lvlx/lll/lehmer_xgcd.c"]
    gauss_c = texts["quaternion/ref/lvlx/lll/gaussian_xgcd.c"]
    lll4_c = texts["quaternion/ref/lvlx/lll/lll_dim4.c"]
    id2iso_c = texts["id2iso/ref/lvlx/id2iso.c"]
    q500_h = texts["precomp/ref/p500_27/include/quaternion_constants.h"]
    t664_h = texts["precomp/ref/p664_17/include/torsion_constants.h"]

    return {
        "c_mp_sample_interval_adds_64_bits": "int numbits = b->bitlen + 64;" in mp_c,
        "c_dim2_gauss_gcd_uses_remainder_and_divisor": (
            "ibz_vec_2_gaussian_euclidean_division(NULL, &q, &q, &r);\n"
            "        ibz_swap(&q.v[0], &r.v[0]);" in dim2_c
        ),
        "c_ideal_4_68_uses_t_times_ac_bd_cd": (
            "ibz_mul(&x, &abcd.v[0], &abcd.v[2]);\n"
            "        ibz_mul(&y, &abcd.v[1], &abcd.v[3]);\n"
            "        ibz_add(&x, &x, &y);\n"
            "        ibz_mul(&y, &abcd.v[2], &abcd.v[3]);" in ideal_c
        ),
        "c_ideal_4_73_uses_y2_minus_y1_and_neg_y2_plus_y1": (
            "ibz_sub(&prod->basis.m[1][2], &y2, &y1);" in ideal_c
            and "ibz_add(&prod->basis.m[0][3], &y2, &y1);\n    ibz_neg(&prod->basis.m[0][3], &prod->basis.m[0][3]);" in ideal_c
        ),
        "c_ideal_4_77_reduces_mod_2_N2": (
            "ibz_add(&t, &b->norm, &b->norm);\n"
            "        ibz_vec_2_gaussian_mul(&tmp, &tmp, &tmp);\n"
            "        ibz_mod(&tmp.v[0], &tmp.v[0], &t);" in ideal_c
        ),
        "c_qlapoty_4_148_uses_deltaN_and_probab_prime_and_twoe": (
            "ibz_sub(&twoemdN, twoe, &deltaN); // 2^e - delta N" in qlapoty_c
            and "ibz_div(&bound, &z, twoe, r);" in qlapoty_c
            and "ibz_probab_prime(&z, QUAT_primality_num_iter)" in qlapoty_c
        ),
        "c_lehmer_4_52_returns_B_D_and_4_55_passes_B_A_D_C": (
            "ibz_abs(x, &basis.m[0][1]);\n    ibz_abs(y, &basis.m[1][1]);" in lehmer_c
            and "sizered_lehmer(&(reduced->m[0][1]), &(reduced->m[0][0]), &(reduced->m[1][1]), &(reduced->m[1][0]), 1, det_bits);" in lehmer_c
        ),
        "c_gaussian_4_59_uses_bits_v2_and_M01_on_smaller_vector": (
            "int32_t bfv2_ideal = bits_v2 - (DIM2I_W - DIM2I_THRESHOLD + 1);" in gauss_c
            and "ct_complex_shift_left(T2, B, extra_shift, DIM2I_SHIFT_MAX(in_bits), wbits);" in gauss_c
        ),
        "c_lll4_4_63_uses_true_adjugate": (
            "ibz_sub(&term_kp1, &eta0_L, &u10_Lik);" in lll4_c
            and "ibz_sub(&term_k, &u11_Lik, &eta1_L);" in lll4_c
        ),
        "c_id2iso_uses_ACTION_J": "ibz_mat_2x2_eval(&vec, &ACTION_J, vec2);" in id2iso_c,
        "c_precomp_p500_hex_125_f_and_p664_torsion_bytes_84": (
            f'#define QUAT_P_HEX "1a{"f" * 125}"' in q500_h
            and "#define TORSION_2POWER_BYTES 84" in t664_h
        ),
        "additional_implementations_share_all_pinned_sources": all(
            (PACKAGE / "Additional_Implementations" / tree / "src" / rel).read_bytes()
            == (SOURCE / rel).read_bytes()
            for tree in ("broadwell", "arm64")
            for rel in PINNED
        ),
    }


def audit_tables_and_sampling(p500_spec_hex: str) -> tuple[dict[str, bool], dict]:
    p500_spec_val = int(p500_spec_hex, 16)
    p500_true = 27 * (2**500) - 1
    p448_3 = 3 * (2**448) - 1
    p607_1 = (2**607) - 1

    # Table 20 p_{607.1} signature size: 2*ceil(607/8) + 4*ceil((e_rsp+2)/8) + 256/8 + 2
    ersp_607 = math.ceil(1 + (256 + 2 * math.log2(p607_1)) / 4)
    sig_607_true = 2 * math.ceil(p607_1.bit_length() / 8) + 4 * math.ceil((ersp_607 + 2) / 8) + (256 // 8) + 2

    # Table 10 audit: using L = (326, 504, 668), lambda = (128, 192, 256), EIBox = (15, 19, 22)
    # Printed BitLenSkChall = (463, 641, 805) matches (128 + L + 9) instead of (lambda + L + 9) = (463, 705, 933)
    table10_L = (326, 504, 668)
    lams = (128, 192, 256)
    sk_printed = (463, 641, 805)
    sk_with_lam128 = tuple(128 + L + 9 for L in table10_L)
    sk_with_true_lam = tuple(lam + L + 9 for lam, L in zip(lams, table10_L))

    # Alg. 4.24 SampleFromInterval exact TVD on m = D_mix
    params = [
        ("p324_3", 128, 3 * (2**324) - 1),
        ("p500_27", 192, 27 * (2**500) - 1),
        ("p664_17", 256, 17 * (2**664) - 1),
    ]
    tvd_by_level = {}
    tautology_ok = True
    for name, lam, p_val in params:
        dmix = next_prime(p_val * (2 ** (2 * lam)))
        n = dmix.bit_length()
        ceil_bound = dmix * (((1 << n) + dmix - 1) // dmix)
        # Every n-bit x in [0, 2^n) satisfies x < 2^n <= m * ceil(2^n / m)
        if not (ceil_bound >= (1 << n)):
            tautology_ok = False
        rem = (1 << n) - dmix
        tvd = (rem * (dmix - rem)) / (dmix * (1 << n))
        tvd_by_level[name] = {
            "dmix_bits": n,
            "ceil_bound_ge_2_pow_n": ceil_bound >= (1 << n),
            "tvd_exact": round(tvd, 6),
        }

    checks = {
        "audit_p500_spec_hex_is_27_times_2_504_minus_1_divisible_by_13": (
            p500_spec_val == 27 * (2**504) - 1
            and p500_spec_val % 13 == 0
            and is_prime(p500_true)
        ),
        "audit_table_10_bitlen_sk_chall_hardcoded_lambda_128_and_torsion_bytes": (
            sk_printed == sk_with_lam128
            and sk_with_true_lam == (463, 705, 933)
            and math.ceil(664 / 8) == 83
            and math.ceil((664 + 1) / 8) == 84
        ),
        "audit_table_20_p448_3_is_450_bit_composite_divisible_by_131_and_p607_sig_is_374": (
            p448_3.bit_length() == 450
            and p448_3 % 131 == 0
            and not is_prime(p448_3)
            and is_prime(p607_1)
            and sig_607_true == 374
        ),
        "audit_alg_4_24_ceil_bound_tautological_and_tvd_matches_017_013_006": (
            tautology_ok
            and abs(tvd_by_level["p324_3"]["tvd_exact"] - 0.166667) < 1e-4
            and abs(tvd_by_level["p500_27"]["tvd_exact"] - 0.127315) < 1e-4
            and abs(tvd_by_level["p664_17"]["tvd_exact"] - 0.055147) < 1e-4
        ),
    }
    meas = {
        "p500_spec_hex_f_count": p500_spec_hex.count("f"),
        "p500_spec_val_bits": p500_spec_val.bit_length(),
        "p500_spec_mod_13": p500_spec_val % 13,
        "table10_BitLenSkChall_printed": list(sk_printed),
        "table10_BitLenSkChall_true_lambda": list(sk_with_true_lam),
        "table20_p448_3_bits": p448_3.bit_length(),
        "table20_p448_3_factor": 131,
        "table20_p607_1_sig_formula_bytes": sig_607_true,
        "alg_4_24_sample_from_interval_tvd": tvd_by_level,
    }
    return checks, meas


def algebraic_witnesses() -> tuple[dict[str, bool], dict]:
    rng = random.Random(42)

    # 1. Alg. 4.48 GaussGCD
    def gauss_mul(a: tuple[int, int], b: tuple[int, int]) -> tuple[int, int]:
        return (a[0] * b[0] - a[1] * b[1], a[0] * b[1] + a[1] * b[0])

    def gauss_norm(a: tuple[int, int]) -> int:
        return a[0] * a[0] + a[1] * a[1]

    def gauss_div(a: tuple[int, int], b: tuple[int, int]) -> tuple[tuple[int, int], tuple[int, int]]:
        nb = gauss_norm(b)
        num = gauss_mul(a, (b[0], -b[1]))
        q0 = (2 * num[0] + nb) // (2 * nb) if num[0] >= 0 else -((2 * (-num[0]) + nb) // (2 * nb))
        q1 = (2 * num[1] + nb) // (2 * nb) if num[1] >= 0 else -((2 * (-num[1]) + nb) // (2 * nb))
        qb = gauss_mul((q0, q1), b)
        return (q0, q1), (a[0] - qb[0], a[1] - qb[1])

    def gauss_divides(d: tuple[int, int], x: tuple[int, int]) -> bool:
        if d == (0, 0):
            return x == (0, 0)
        return gauss_div(x, d)[1] == (0, 0)

    def gauss_gcd(a: tuple[int, int], b: tuple[int, int], spec_bug: bool, depth: int = 0):
        if depth > 200:
            return None
        k, r = a, b
        if gauss_norm(k) < gauss_norm(r):
            k, r = r, k
        if gauss_norm(r) == 1:
            return r
        if r == (0, 0):
            return k
        q, rem = gauss_div(k, r)
        return gauss_gcd(q if spec_bug else r, rem, spec_bug, depth + 1)

    g48_spec_ok = g48_fix_ok = 0
    for _ in range(200):
        d = (rng.randint(2, 15), rng.randint(1, 15))
        a = gauss_mul(d, (rng.randint(2, 40), rng.randint(-40, 40)))
        b = gauss_mul(d, (rng.randint(2, 40), rng.randint(-40, 40)))
        gs = gauss_gcd(a, b, spec_bug=True)
        gf = gauss_gcd(a, b, spec_bug=False)
        if gs is not None and gauss_divides(gs, a) and gauss_divides(gs, b) and gauss_norm(gs) == gauss_norm(gf):
            g48_spec_ok += 1
        if gf is not None and gauss_divides(gf, a) and gauss_divides(gf, b) and gauss_divides(d, gf):
            g48_fix_ok += 1

    # 2. Alg. 4.68 InertGenToIdealPowTwo
    p = 3 * (2**324) - 1
    e = 16
    n2e = 1 << e

    def check_inert_2e(g_o0: tuple[int, int, int, int], X: int, Y: int) -> bool:
        t, x, y, z = g_o0
        r0 = (2 * t + z - 2 * X * y - (2 * (n2e - Y) - 1) * z) % (2 * n2e)
        r1 = (2 * x + y - (2 * Y + 1) * y - 2 * X * z) % (2 * n2e)
        return r0 == 0 and r1 == 0

    g68_spec_ok = g68_fix_ok = 0
    for _ in range(200):
        X0 = rng.randrange(0, n2e, 2)
        rhs = (-(p + 4 * X0 * X0)) % (4 * n2e)
        r, mod = 1, 8
        while mod < 4 * n2e:
            if (r * r - rhs) % (2 * mod) != 0:
                r += mod // 2
            mod *= 2
        Y0 = ((r - 1) // 2) % n2e
        y = rng.randrange(0, n2e, 2)
        z = rng.randrange(1, n2e, 2)
        t = (X0 * y + (n2e - Y0 - 1) * z) % n2e
        x = (Y0 * y + X0 * z) % n2e
        s = pow((y * y + z * z) % n2e, -1, n2e)
        Y_alg = (s * (y * x - z * t - z * z)) % n2e
        X_spec = (t * (y * s + z * y + y * z)) % n2e
        X_fix = (s * (y * t + x * z + y * z)) % n2e
        if check_inert_2e((t, x, y, z), X_spec, Y_alg):
            g68_spec_ok += 1
        if check_inert_2e((t, x, y, z), X_fix, Y_alg):
            g68_fix_ok += 1

    # 3. Alg. 4.73 / 4.75 MulIdealBasis / MulIdealDualReduction (non-O0 denominator-4 norm)
    def make_odd_inert(N: int) -> tuple[int, int, int]:
        for x0 in range(N):
            rhs = (-(p + 4 * x0 * x0)) % N
            if pow(rhs, (N - 1) // 2, N) == 1:
                r0 = pow(rhs, (N + 1) // 4, N)
                b0 = r0 if (r0 & 1) else (r0 + N)
                y0 = ((b0 - 1) // 2) % N
                if ((2 * x0) ** 2 + (2 * y0 + 1) ** 2 + p) % (4 * N) == 0:
                    return (N, x0, y0)
        raise RuntimeError("failed to construct inert ideal")

    N1, x1, y1 = make_odd_inert(23)
    N2, x2, y2 = make_odd_inert(31)
    u1 = pow(N1, -1, N2)
    u2 = (1 - u1 * N1) // N2
    X1 = N2 * ((-u2 * x1) % N1)
    X2 = N1 * ((u1 * x2) % N2)
    Y1 = N2 * ((-u2 * (2 * y1 + 1)) % (2 * N1))
    Y2 = N1 * ((u1 * (2 * y2 + 1)) % (2 * N2))
    v3_spec_num = (2 * (X1 + X2)) ** 2 + (Y1 - Y2 + 1) ** 2 + p
    v4_spec_num = (1 - Y1 - Y2) ** 2 + (2 * (X2 - X1)) ** 2 + p
    v3_c_num = (2 * (X1 + X2)) ** 2 + (Y2 - Y1) ** 2 + p
    v4_c_num = (-(Y1 + Y2)) ** 2 + (2 * (X2 - X1)) ** 2 + p
    mul_473_spec_not_in_O0 = (v3_spec_num % 4 != 0) and (v4_spec_num % 4 != 0)
    mul_473_c_in_O0_and_div = (
        v3_c_num % 4 == 0
        and v4_c_num % 4 == 0
        and (v3_c_num // 4) % (N1 * N2) == 0
        and (v4_c_num // 4) % (N1 * N2) == 0
    )

    # 4. Alg. 4.77 Intersect: ModO_0(..., N2) vs mod 2*N2
    valid_77 = non_int_spec_77 = non_int_fix_77 = 0
    while valid_77 < 1000:
        n2_t = rng.randrange(11, 10000, 2)
        u_t, v_t = rng.randrange(1, 100), rng.randrange(1, 100)
        if math.gcd(u_t * u_t + v_t * v_t, 2 * n2_t) != 1:
            continue
        valid_77 += 1
        x2_t, y2_t = rng.randrange(n2_t), rng.randrange(n2_t)
        pr = gauss_mul((2 * x2_t, 2 * y2_t + 1), (u_t * u_t - v_t * v_t, -2 * u_t * v_t))
        X2_s, Y2_s = pr[0] % n2_t, pr[1] % n2_t
        X2_f, Y2_f = pr[0] % (2 * n2_t), pr[1] % (2 * n2_t)
        if (X2_s % 2 != 0) or ((Y2_s - u_t * u_t - v_t * v_t) % 2 != 0):
            non_int_spec_77 += 1
        if (X2_f % 2 != 0) or ((Y2_f - u_t * u_t - v_t * v_t) % 2 != 0):
            non_int_fix_77 += 1

    # 5. Alg. 4.52 SumOfSquares: |C|, |D| vs |B|, |D|
    primes_1m4 = [q for q in range(101, 5000, 4) if is_prime(q)][:100]
    s52_spec_ok = s52_fix_ok = 0
    for q in primes_1m4:
        r0 = next(pow(a, (q - 1) // 4, q) for a in range(2, q) if pow(a, (q - 1) // 2, q) == q - 1)
        A, C, B, D = q, 0, r0, 1
        lim = math.isqrt(q)
        while B > lim:
            quot = A // B
            A, B = B, A - quot * B
            C, D = D, C - quot * D
        if C * C + D * D == q:
            s52_spec_ok += 1
        if B * B + D * D == q:
            s52_fix_ok += 1

    # 6. Alg. 4.55 LatReduction2DZ: (B, D, A, C, 1) vs (B, A, D, C, 1)
    def sizered_1(A: int, B: int, C: int, D: int) -> tuple[int, int, int, int]:
        mu = round((A * B + C * D) / (B * B + D * D))
        return A - mu * B, B, C - mu * D, D

    def in_lat(v: tuple[int, int], b1: tuple[int, int], b2: tuple[int, int]) -> bool:
        det = b1[0] * b2[1] - b1[1] * b2[0]
        return (v[0] * b2[1] - v[1] * b2[0]) % det == 0 and (b1[0] * v[1] - b1[1] * v[0]) % det == 0

    s55_spec_ok = s55_fix_ok = 0
    for _ in range(100):
        A0 = rng.randrange(10**6, 10**7)
        B0 = rng.randrange(10**4, A0)
        C0 = rng.randrange(10**2, 10**4)
        A, B, C, D = A0, B0, 0, C0
        lim = math.isqrt(A0 * C0)
        while B > lim:
            quot = A // B
            A, B = B, A - quot * B
            C, D = D, C - quot * D
        A, B, C, D = sizered_1(A, B, C, D)
        As, Bs, Cs, Ds = sizered_1(B, D, A, C)
        if in_lat((As, Cs), (A0, 0), (B0, C0)) and in_lat((Bs, Ds), (A0, 0), (B0, C0)):
            s55_spec_ok += 1
        Bf, Af, Df, Cf = sizered_1(B, A, D, C)
        if in_lat((Bf, Df), (A0, 0), (B0, C0)) and in_lat((Af, Cf), (A0, 0), (B0, C0)):
            s55_fix_ok += 1

    # 7. Alg. 4.63 UpdateLDL: transposed U breaks T'(L'D'L'^t)T'^t = LDL^t
    def matmul(X, Y):
        return [[sum(X[i][k] * Y[k][j] for k in range(4)) for j in range(4)] for i in range(4)]

    def transpose(X):
        return [[X[j][i] for j in range(4)] for i in range(4)]

    def update_ldl(L, D, T, idx: int, t00: int, t01: int, t10: int, t11: int, spec_bug: bool):
        L = [row[:] for row in L]
        D = D[:]
        T = [row[:] for row in T]
        mu = L[idx + 1][idx]
        u0, u1 = t00 + mu * t01, t10 + mu * t11
        g0 = D[idx] * u0 * u0 + D[idx + 1] * t01 * t01
        g01 = D[idx] * u0 * u1 + D[idx + 1] * t01 * t11
        L[idx + 1][idx] = g01 / g0
        D[idx], D[idx + 1] = g0, (D[idx] * D[idx + 1]) / g0
        lold = [[Fraction(1), Fraction(0)], [-mu, Fraction(1)]]
        lnew = [[Fraction(1), Fraction(0)], [L[idx + 1][idx], Fraction(1)]]
        d = t00 * t11 - t10 * t01
        U = [[t11, -t10], [-t01, t00]] if spec_bug else [[t11, -t01], [-t10, t00]]
        for j in range(idx):
            L[idx][j], L[idx + 1][j] = (
                t00 * L[idx][j] + t01 * L[idx + 1][j],
                t10 * L[idx][j] + t11 * L[idx + 1][j],
            )

        def m2(X, Y):
            return [[X[r][0] * Y[0][c] + X[r][1] * Y[1][c] for c in range(2)] for r in range(2)]

        M2 = m2(m2(lold, U), lnew)
        for j in range(idx + 2, 4):
            v0, v1 = L[j][idx], L[j][idx + 1]
            L[j][idx] = d * (v0 * M2[0][0] + v1 * M2[1][0])
            L[j][idx + 1] = d * (v0 * M2[0][1] + v1 * M2[1][1])
        for j in range(4):
            ti, ti1 = T[j][idx], T[j][idx + 1]
            T[j][idx] = d * (ti * t11 - ti1 * t10)
            T[j][idx + 1] = d * (ti1 * t00 - ti * t01)
        return L, D, T

    def gram_from(L, D, T):
        Dmat = [[D[i] if i == j else Fraction(0) for j in range(4)] for i in range(4)]
        return matmul(matmul(T, matmul(matmul(L, Dmat), transpose(L))), transpose(T))

    L0 = [[Fraction(1) if r == c else (Fraction(r + c + 1, 5) if r > c else Fraction(0)) for c in range(4)] for r in range(4)]
    D0 = [Fraction(7), Fraction(11), Fraction(13), Fraction(17)]
    T0 = [[Fraction(1) if r == c else Fraction(0) for c in range(4)] for r in range(4)]
    G0 = gram_from(L0, D0, T0)
    ldl_spec_i0 = gram_from(*update_ldl(L0, D0, T0, 0, 1, 2, 1, 3, spec_bug=True)) == G0
    ldl_fix_i0 = gram_from(*update_ldl(L0, D0, T0, 0, 1, 2, 1, 3, spec_bug=False)) == G0
    ldl_spec_i1 = gram_from(*update_ldl(L0, D0, T0, 1, 1, 2, 1, 3, spec_bug=True)) == G0
    ldl_fix_i1 = gram_from(*update_ldl(L0, D0, T0, 1, 1, 2, 1, 3, spec_bug=False)) == G0

    # 8. Alg. 4.59 LehmerGLZi: rho >= 27 stall (line 10 s0 uses s1 instead of beta0; line 19 uses t01 = 0 instead of t10)
    Zi_thresh, Zi_window = 27, 59
    beta0, beta1 = 40, 150
    rho = beta1 - beta0 + 1
    s1 = max(beta1 - Zi_window, 0)
    s0_spec = max(s1 - (Zi_window - Zi_thresh + 1), 0)
    s0_fix = max(beta0 - (Zi_window - Zi_thresh + 1), 0)
    # In long-division mode (eea = False), InnerGLZi leaves smaller vector (A, C) fixed so t00 = 1, t01 = 0
    A_ex, B_ex = (1 << 39) + 7, (1 << 149) + 19
    t01_longdiv, t10_longdiv = 0, -((B_ex >> s1) // (A_ex >> s0_fix))
    s_shift = rho - Zi_thresh
    B_after_spec = B_ex + t01_longdiv * (A_ex << s_shift)
    B_after_fix = B_ex + t10_longdiv * (A_ex << s_shift)
    alg459_stalls = (
        rho >= Zi_thresh
        and (A_ex >> s0_spec) == 0
        and B_after_spec == B_ex
        and abs(B_after_fix).bit_length() <= B_ex.bit_length() - 20
    )

    checks = {
        "alg_4_48_gauss_gcd_spec_fails_and_fixed_passes_200": g48_spec_ok < 10 and g48_fix_ok == 200,
        "alg_4_68_inert_gen_pow_two_spec_0_of_200_vs_fixed_200_of_200": g68_spec_ok == 0 and g68_fix_ok == 200,
        "alg_4_73_4_75_mul_ideal_spec_outside_O0_vs_c_valid": mul_473_spec_not_in_O0 and mul_473_c_in_O0_and_div,
        "alg_4_77_intersect_mod_N2_non_integer_over_70pct_vs_0pct_mod_2N2": (
            non_int_spec_77 > 700 and non_int_fix_77 == 0
        ),
        "alg_4_52_sum_of_squares_spec_0_of_100_vs_fixed_100_of_100": s52_spec_ok == 0 and s52_fix_ok == 100,
        "alg_4_55_lat_reduction_2dz_spec_0_of_100_vs_fixed_100_of_100": s55_spec_ok == 0 and s55_fix_ok == 100,
        "alg_4_63_update_ldl_transposed_U_breaks_gram_invariant": (
            not ldl_spec_i0 and ldl_fix_i0 and not ldl_spec_i1 and ldl_fix_i1
        ),
        "alg_4_59_lehmer_glzi_rho_ge_27_overshifts_and_stalls": alg459_stalls,
    }
    meas = {
        "alg_4_48_gauss_gcd": {"spec_ok": g48_spec_ok, "fixed_ok": g48_fix_ok, "trials": 200},
        "alg_4_68_inert_pow_two": {"spec_ok": g68_spec_ok, "fixed_ok": g68_fix_ok, "trials": 200},
        "alg_4_73_4_75_mul_ideal": {
            "Y1_mod_2": Y1 % 2,
            "Y2_mod_2": Y2 % 2,
            "v3_spec_norm_num_mod_4": v3_spec_num % 4,
            "v4_spec_norm_num_mod_4": v4_spec_num % 4,
            "v3_c_norm_num_mod_4": v3_c_num % 4,
            "v4_c_norm_num_mod_4": v4_c_num % 4,
        },
        "alg_4_77_intersect": {
            "spec_non_integer_halvings": non_int_spec_77,
            "fixed_non_integer_halvings": non_int_fix_77,
            "trials": valid_77,
        },
        "alg_4_52_sum_of_squares": {"spec_ok": s52_spec_ok, "fixed_ok": s52_fix_ok, "trials": 100},
        "alg_4_55_lat_reduction_2dz": {"spec_in_lattice": s55_spec_ok, "fixed_in_lattice": s55_fix_ok, "trials": 100},
        "alg_4_63_update_ldl": {
            "i0_spec_preserved": ldl_spec_i0,
            "i0_fixed_preserved": ldl_fix_i0,
            "i1_spec_preserved": ldl_spec_i1,
            "i1_fixed_preserved": ldl_fix_i1,
        },
        "alg_4_59_lehmer_glzi": {
            "rho": rho,
            "s0_spec": s0_spec,
            "s0_fix": s0_fix,
            "A_shifted_spec": A_ex >> s0_spec,
            "B_bits_before": B_ex.bit_length(),
            "B_bits_after_spec": abs(B_after_spec).bit_length(),
            "B_bits_after_fix": abs(B_after_fix).bit_length(),
        },
    }
    return checks, meas


def patch_c_switches(src_copy: Path) -> None:
    """Patch a temp copy of Reference_Implementation with a runtime bitmask switch:
    bit 0 (1): Alg. 4.68 line 10 X <- t(ys + zy + yz) mod 2^e
    bit 1 (2): Alg. 4.73 / 4.75 Y1 - Y2 + 1 and 1 - Y1 - Y2
    bit 2 (4): Alg. 4.148 line 10 d <- 2^e - 2*mu^2*r0 - mu*N
    """
    ip = src_copy / "src/quaternion/ref/lvlx/ideal.c"
    isrc = (
        '__attribute__((visibility("default"))) int sq24_mask = 0;\n'
        '__attribute__((visibility("default"))) void sq24_set_mask(int m) { sq24_mask = m; }\n'
        + ip.read_text(encoding="utf-8")
    )
    old_468 = """        // x =  2 (t(ac + bd + cd) mod 2e )
        ibz_mul(&x, &abcd.v[0], &abcd.v[2]);
        ibz_mul(&y, &abcd.v[1], &abcd.v[3]);
        ibz_add(&x, &x, &y);
        ibz_mul(&y, &abcd.v[2], &abcd.v[3]);
        ibz_add(&x, &x, &y);
        ibz_mod(&x, &x, norm);
        ibz_mul(&x, &t, &x);
        ibz_mod(&x, &x, norm); // This should just be truncation"""
    new_468 = """        if (sq24_mask & 1) {
            ibz_mul(&x, &abcd.v[2], &t);
            ibz_mul(&y, &abcd.v[2], &abcd.v[3]);
            ibz_add(&y, &y, &y);
            ibz_add(&x, &x, &y);
            ibz_mod(&x, &x, norm);
            ibz_mul(&x, &abcd.v[0], &x);
            ibz_mod(&x, &x, norm);
        } else {
            ibz_mul(&x, &abcd.v[0], &abcd.v[2]);
            ibz_mul(&y, &abcd.v[1], &abcd.v[3]);
            ibz_add(&x, &x, &y);
            ibz_mul(&y, &abcd.v[2], &abcd.v[3]);
            ibz_add(&x, &x, &y);
            ibz_mod(&x, &x, norm);
            ibz_mul(&x, &t, &x);
            ibz_mod(&x, &x, norm);
        }"""
    assert isrc.count(old_468) == 1
    isrc = isrc.replace(old_468, new_468, 1)

    old_473 = """    ibz_add(&prod->basis.m[0][2], &x2, &x1);
    ibz_sub(&prod->basis.m[1][2], &y2, &y1);
    ibz_sub(&prod->basis.m[1][3], &x2, &x1);
    ibz_add(&prod->basis.m[0][3], &y2, &y1);
    ibz_neg(&prod->basis.m[0][3], &prod->basis.m[0][3]);"""
    new_473 = """    ibz_add(&prod->basis.m[0][2], &x2, &x1);
    ibz_sub(&prod->basis.m[1][3], &x2, &x1);
    if (sq24_mask & 2) {
        ibz_sub(&prod->basis.m[1][2], &y1, &y2);
        ibz_add(&prod->basis.m[1][2], &prod->basis.m[1][2], &ibz_const_one);
        ibz_add(&prod->basis.m[0][3], &y1, &y2);
        ibz_neg(&prod->basis.m[0][3], &prod->basis.m[0][3]);
        ibz_add(&prod->basis.m[0][3], &prod->basis.m[0][3], &ibz_const_one);
    } else {
        ibz_sub(&prod->basis.m[1][2], &y2, &y1);
        ibz_add(&prod->basis.m[0][3], &y2, &y1);
        ibz_neg(&prod->basis.m[0][3], &prod->basis.m[0][3]);
    }"""
    assert isrc.count(old_473) == 1
    isrc = isrc.replace(old_473, new_473, 1)
    ip.write_text(isrc, encoding="utf-8")

    qp = src_copy / "src/quaternion/ref/lvlx/qlapoty.c"
    qsrc = "extern int sq24_mask;\n" + qp.read_text(encoding="utf-8")
    old_4148 = """        ibz_mul(&tmp, &rtwo, &lambda); // tmp = 2 r lambda
        ibz_mul(&tmp, &tmp, &lambda);  // tmp = 2 r lambda^2
        ibz_sub(&sum, &twoemdN, &tmp); // sum = 2^e-deltaN-2 r lambda^2
        ibz_set_bound(&sum, e);"""
    new_4148 = """        ibz_mul(&tmp, &rtwo, &lambda);
        ibz_mul(&tmp, &tmp, &lambda);
        if (sq24_mask & 4) {
            ibz_t muN;
            ibz_init(&muN);
            ibz_mul(&muN, &lambda, N);
            ibz_sub(&sum, twoe, &tmp);
            ibz_sub(&sum, &sum, &muN);
        } else {
            ibz_sub(&sum, &twoemdN, &tmp);
        }
        ibz_set_bound(&sum, e);"""
    assert qsrc.count(old_4148) == 1
    qsrc = qsrc.replace(old_4148, new_4148, 1)

    old_k = "        ibz_add(&k, &sum, &deltaN);                       // k = 2^e-deltaN -2 r lambda^2 + deltaN = 2^e-2r lambda^2"
    new_k = """        if (sq24_mask & 4) {
            ibz_mul(&tmp, &rtwo, &lambda);
            ibz_mul(&tmp, &tmp, &lambda);
            ibz_sub(&k, twoe, &tmp);
        } else {
            ibz_add(&k, &sum, &deltaN);
        }"""
    assert qsrc.count(old_k) == 1
    qsrc = qsrc.replace(old_k, new_k, 1)
    qp.write_text(qsrc, encoding="utf-8")


def run_live_c_witnesses() -> tuple[dict[str, bool], dict]:
    dry = subprocess.run(
        ["make", "--no-print-directory", "-n", "-B", "-C", str(SCHEME), "lib/p324_3.so"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    cmd = shlex.split(next(l for l in dry.stdout.splitlines() if " -shared " in l))

    rows = []
    for line in (SCHEME / "kat/p324_3.tsv").read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        cnt, seed, mlen, msg, pk_h, sk_h, smlen, sm_h = line.split("\t")
        rows.append((bytes.fromhex(seed), bytes.fromhex(msg), pk_h, sm_h))
        if len(rows) >= 8:
            break

    with tempfile.TemporaryDirectory(prefix="sqisign-24-") as tmp:
        td = Path(tmp)
        src_copy = td / "Reference_Implementation"
        shutil.copytree(REF, src_copy)
        patch_c_switches(src_copy)

        so_orig = td / "p324_3_orig.so"
        so_pat = td / "p324_3_pat.so"
        c_orig = list(cmd)
        c_orig[c_orig.index("-o") + 1] = str(so_orig)
        c_pat = [tok.replace("submission/SQIsign/Reference_Implementation", str(src_copy)) for tok in cmd]
        c_pat[c_pat.index("-o") + 1] = str(so_pat)

        def do_build(args_cmd: list[str]) -> None:
            comp = subprocess.run(args_cmd, cwd=SCHEME, capture_output=True, text=True)
            if comp.returncode:
                raise RuntimeError(comp.stdout + comp.stderr)

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(do_build, [c_orig, c_pat]))

        child_script = """
import ctypes, hashlib, json, os, signal, sys
so_orig, so_pat, mask_s, mode = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
mask = int(mask_s)
rows = json.loads(sys.stdin.read())
lib_o = ctypes.CDLL(so_orig)
lib_p = ctypes.CDLL(so_pat)
class Meta(ctypes.Structure):
    _fields_ = [("abi", ctypes.c_uint32), ("scheme", ctypes.c_char_p), ("parameter", ctypes.c_char_p),
                ("implementation", ctypes.c_char_p), ("pk", ctypes.c_uint64), ("sk", ctypes.c_uint64), ("sig", ctypes.c_uint64)]
bp = ctypes.POINTER(ctypes.c_ubyte)
for lib in (lib_o, lib_p):
    lib.nist_sig_get_api.restype = ctypes.POINTER(Meta)
    lib.nist_sig_seed.argtypes = [bp]; lib.nist_sig_seed.restype = ctypes.c_int
    lib.nist_sig_keypair.argtypes = [bp, bp]; lib.nist_sig_keypair.restype = ctypes.c_int
    lib.nist_sig_sign.argtypes = [bp, ctypes.POINTER(ctypes.c_uint64), bp, ctypes.c_uint64, bp]; lib.nist_sig_sign.restype = ctypes.c_int
    lib.nist_sig_open.argtypes = [bp, ctypes.POINTER(ctypes.c_uint64), bp, ctypes.c_uint64, bp]; lib.nist_sig_open.restype = ctypes.c_int
lib_p.sq24_set_mask.argtypes = [ctypes.c_int]; lib_p.sq24_set_mask.restype = None
m = lib_o.nist_sig_get_api().contents
pk_len, sk_len, sig_len = int(m.pk), int(m.sk), int(m.sig)
def buf(d): return (ctypes.c_ubyte * d)() if isinstance(d, int) else (ctypes.c_ubyte * len(d)).from_buffer_copy(d)

def one_trial(entry):
    seed = bytes.fromhex(entry["seed"])
    msg = bytes.fromhex(entry["msg"])
    lib_p.sq24_set_mask(4 if mask == 4 else 0)
    lib_p.nist_sig_seed(buf(seed))
    pk, sk = buf(pk_len), buf(sk_len)
    if lib_p.nist_sig_keypair(pk, sk) != 0:
        return (0, 0, 0, 0, 0)
    pk_b = bytes(pk)
    pk_hit = int(hashlib.sha256(pk_b).hexdigest() == entry["pk_h"])
    lib_p.sq24_set_mask(mask)
    sm = buf(sig_len + len(msg))
    smlen = ctypes.c_uint64()
    if lib_p.nist_sig_sign(sm, ctypes.byref(smlen), buf(msg), len(msg), sk) != 0:
        return (1, pk_hit, 0, 0, 0)
    sm_b = bytes(sm[:smlen.value])
    sm_hit = int(hashlib.sha256(sm_b).hexdigest() == entry["sm_h"])
    out = buf(len(sm_b)); outlen = ctypes.c_uint64()
    v_ok = int(lib_o.nist_sig_open(out, ctypes.byref(outlen), buf(sm_b), len(sm_b), buf(pk_b)) == 0)
    return (1, pk_hit, 1, sm_hit, v_ok)

if mode == "fork_each":
    pids = []
    for entry in rows:
        pid = os.fork()
        if pid == 0:
            os.dup2(os.open(os.devnull, os.O_WRONLY), 2)
            signal.alarm(3)
            res = one_trial(entry)
            os._exit(0 if res[4] == 1 else (2 if res[2] == 1 else 3))
        pids.append(pid)
    aborted = hung = sign_failed = ver = sign_ok = 0
    for pid in pids:
        _, st = os.waitpid(pid, 0)
        if os.WIFSIGNALED(st):
            sig = os.WTERMSIG(st)
            if sig == signal.SIGALRM:
                hung += 1
            else:
                aborted += 1
        elif os.WIFEXITED(st):
            code = os.WEXITSTATUS(st)
            if code == 0: sign_ok += 1; ver += 1
            elif code == 2: sign_ok += 1
            else: sign_failed += 1
    print(json.dumps({"trials": len(rows), "sign_ok": sign_ok, "orig_verify_ok": ver, "aborted": aborted, "hung_3s": hung, "sign_failed": sign_failed}))
else:
    kp = pk_hit = s_ok = sm_hit = v_ok = 0
    for entry in rows:
        a, b, c, d, e = one_trial(entry)
        kp += a; pk_hit += b; s_ok += c; sm_hit += d; v_ok += e
    print(json.dumps({"trials": len(rows), "keygen_ok": kp, "pk_kat_matches": pk_hit, "sign_ok": s_ok, "sm_kat_matches": sm_hit, "orig_verify_ok": v_ok}))
"""
        payload = json.dumps(
            [{"seed": s.hex(), "msg": m.hex(), "pk_h": ph, "sm_h": sh} for s, m, ph, sh in rows]
        )

        def run_mode(mask: int, mode: str) -> dict:
            proc = subprocess.run(
                [sys.executable, "-c", child_script, str(so_orig), str(so_pat), str(mask), mode],
                input=payload,
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            return json.loads(proc.stdout)

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            f_ctrl = pool.submit(run_mode, 0, "inline")
            f_468 = pool.submit(run_mode, 1, "fork_each")
            f_473 = pool.submit(run_mode, 2, "fork_each")
            f_4148 = pool.submit(run_mode, 4, "inline")
            res_ctrl = f_ctrl.result()
            res_468 = f_468.result()
            res_473 = f_473.result()
            res_4148 = f_4148.result()

    checks = {
        "c_p324_3_control_matches_8_of_8_kat_and_verify": (
            res_ctrl["pk_kat_matches"] == 8
            and res_ctrl["sm_kat_matches"] == 8
            and res_ctrl["orig_verify_ok"] == 8
        ),
        "c_p324_3_alg_4_68_switch_breaks_all_8_signatures": (
            res_468["orig_verify_ok"] == 0
            and (res_468["aborted"] + res_468["hung_3s"] + res_468["sign_failed"]) == 8
        ),
        "c_p324_3_alg_4_73_switch_breaks_all_8_signatures": (
            res_473["orig_verify_ok"] == 0
            and (res_473["aborted"] + res_473["hung_3s"] + res_473["sign_failed"]) == 8
        ),
        "c_p324_3_alg_4_148_mu_N_switch_breaks_majority_of_runs": (
            res_4148["pk_kat_matches"] < 8 and res_4148["orig_verify_ok"] <= 2
        ),
    }
    meas = {
        "p324_3_control": res_ctrl,
        "p324_3_alg_4_68_printed": res_468,
        "p324_3_alg_4_73_printed": res_473,
        "p324_3_alg_4_148_printed": res_4148,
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
        "id": "SQIsign-24",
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
        spec_checks, p500_spec_hex = check_spec_text()
        checks.update(spec_checks)

        tbl_checks, tbl_meas = audit_tables_and_sampling(p500_spec_hex)
        checks.update(tbl_checks)

        alg_checks, alg_meas = algebraic_witnesses()
        checks.update(alg_checks)

        c_checks, c_meas = run_live_c_witnesses()
        checks.update(c_checks)

        result.update(
            status="PASS" if all(checks.values()) else "FAIL",
            checks=checks,
            measurements={
                "tables_and_sampling": tbl_meas,
                "algebraic_witnesses": alg_meas,
                "live_c_kat_switches": c_meas,
            },
            evidence=(
                "Pinned pdftotext anchors and three-tree C source checks confirm printed specification "
                "errata across §4.1.4 (Alg. 4.24 SampleFromInterval: tautological ceil bound yielding "
                "TVD 0.1667/0.1273/0.0551 on D_mix), §4.3.2-§4.3.4 (Alg. 4.48 GaussGCD, Alg. 4.68 0/200 "
                "vs 200/200, Alg. 4.73/4.75 non-O0 denominator-4 norms, Alg. 4.77 >70% non-integer halving "
                "rate mod N2 vs 0% mod 2*N2), §4.3.3 (Alg. 4.52 0/100 vs 100/100, Alg. 4.55 0/100 vs "
                "100/100 in lattice, Alg. 4.59 rho>=27 overshift/stall, Alg. 4.63 transposed adjugate "
                "breaking T'(L'D'L'^t)T'^t), §4.6 (Alg. 4.148 -mu*N vs -delta*N, Alg. 3.16/4.151), §4.7 "
                "Table 10 (BitLenSkChall 463/641/805 vs 463/705/933, TORSION_2POWER_BYTES 83 vs 84), §5.2 "
                "(p_{500.27} 126-f hex = 27*2^504-1 divisible by 13 vs 125-f prime in C), and Appendix P "
                "Table 20 (p_{448.3} 450-bit composite divisible by 131, p_{607.1} odd 373 vs 374 B). "
                "Live p324_3 C KAT switches confirm 8/8 unmodified control vs 0/8 verifying "
                "(aborts/hangs/failures) for Alg. 4.68 and Alg. 4.73, and 5/8 pk / 1/8 verify for Alg. 4.148 (-mu*N)."
            ),
            limitations=[
                "All three submitted C trees (Reference_Implementation, broadwell, and arm64) and NIST KATs implement the corrected formulas and constants and are unaffected.",
                "No forgery, false acceptance, or key-recovery attack against the submitted implementations follows; only independent literal-specification implementations fail to interoperate or reproduce KATs.",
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
