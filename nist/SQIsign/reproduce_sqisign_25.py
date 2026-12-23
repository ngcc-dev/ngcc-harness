#!/usr/bin/env python3
"""SQIsign-25: DivideMinima in qlapoty.c squares fivevec instead of multiplying by (2 +/- i), aborting on high 5-valuation ideals.

Independently verifies the repeated-squaring bug in quat_qlapoty_initialize_bounds
(src/quaternion/ref/lvlx/qlapoty.c:267-271, byte-identical across
Reference_Implementation, broadwell, and arm64 for p324_3, p500_27, and p664_17)
implementing Algorithm 4.147 (DivideMinima, SQIsign-spec.pdf physical p. 88).

When b - a <= log_2(N)^2 and h = v_5(gcd(s_0, t_0)) >= 3 (within the loop bound
fivef < log_2(N)^4 at qlapoty.c:247, which permits h <= 13 for ~152-bit p324_3
ideals because fivef is tested before multiplying by 5, matching Alg. 4.147),
the loop multiplies fivevec by itself (h - 1) times, computing (2 +/- i)^(2^(h-1))
instead of (2 +/- i)^h:
- h = 2: 2^(2-1) = 2 (coincidentally matches norm 5^2 = 25);
- h = 3: norm(fivevec) = 5^4 = 625 instead of 5^3 = 125 (still passes);
- h in {4, 5, 6}: norm(fivevec) = 5^8, 5^16, 5^32 (19, 38, 75 bits) vs exact
  5^4, 5^5, 5^6, yet unmodified quat_qlapoty still returns 1 (passes),
  pinpointing the exact failure threshold at h >= 7;
- h in {7, 8, 9, 10}: norm(fivevec) = 5^64, 5^128, 5^256, 5^512 (149, 298, 595,
  1189 bits), inflating alpha_0's norm past 2^e so quat_qlapoty_loop_two fails
  (quat_qlapoty returns 0 on 4/4 valid ~152-bit inert O_0-ideals, causing
  dim2id2iso_ideal_to_isogeny_qlapoty at dim2id2iso.c:38-41 to call abort() on
  line 40), whereas a 1-line base-multiplication fix succeeds 4/4 with exact
  5^h norms.

What the script does, on unmodified pinned sources (all builds inside
tempfile.TemporaryDirectory()):

1. Pins SQIsign-spec.pdf SHA-256 and checks the pdftotext anchor for Algorithm
   4.147 (physical p. 88).
2. Pins qlapoty.c and dim2id2iso.c (and checks byte-identity across broadwell
   and arm64).
3. Compiles unmodified p324_3 and a temporary 1-line base-multiplication-fixed
   p324_3 with a small C driver in parallel.
4. Constructs valid ~152-bit odd inert O_0-ideals for h in {2, 3, 4, 5, 6, 7, 8,
   9, 10} and checks:
   - h = 2 control: both unmodified and fixed produce norm 25 = 5^2 and succeed;
   - h = 3: unmodified produces norm 625 = 5^4 vs fixed 125 = 5^3 and succeeds;
   - h in {4, 5, 6}: unmodified produces inflated 5^(2^(h-1)) norms (19/38/75
     bits) yet still returns 1 on 3/3 (establishing the h >= 7 threshold);
   - h in {7, 8, 9, 10}: unmodified quat_qlapoty returns 0 on 4/4 (with exact
     5^(2^(h-1)) bit sizes 149/298/595/1189) and dim2id2iso aborts with SIGABRT
     on h = 7, whereas fixed quat_qlapoty succeeds 4/4 with exact 5^h norms and
     valid norm equations, and dim2id2iso returns 1 cleanly on h = 7.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler, make, or pdftotext).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import hashlib
import json
import math
import os
import random
import re
import shlex
import shutil
import signal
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
    "quaternion/ref/lvlx/qlapoty.c": "fe7480c0554de6dcdf2e9a844de8f5df7258d842867faa2245934a2ad9151c95",
    "id2iso/ref/lvlx/dim2id2iso.c": "094a5446ecbcc684e2dc9bcd66430c7aa70cef2113851f3fdb18424c860673ee",
}

P324_3 = 3 * (2**324) - 1

DRIVER = r"""
#include <stdint.h>
#include <stdio.h>
#include <mp.h>
#include <quaternion.h>
#include <lll.h>
#include <ec.h>
#include <id2iso.h>
#include <quaternion_constants.h>
#include <quaternion_data.h>
#include <prng.h>
#include "internal.h"
#include <nist_sig_api.h>

void quat_qlapoty_gen_to_dim2_lattice(ibz_mat_2x2_t *lat, ibz_vec_2_t *target, const quat_alg_elem_t *gen, const ibz_t *N);
int quat_qlapoty_initialize_bounds(ibz_vec_2_t *ab, ibz_vec_2_t *omega, quat_alg_elem_t *gen,
                                   uint32_t *f_and_big_interval, const ibz_t *N,
                                   const ibz_mat_2x2_t *Li, const ibz_t *twoe);

__attribute__((visibility("default")))
int sq25_test_ideal(const char *N_hex, const char *x_hex, const char *y_hex,
                    uint32_t *out_h, uint64_t *out_ratio_val, uint64_t *out_ratio_bits,
                    uint32_t *out_norm_eq_ok)
{
    unsigned char seed[48] = {1, 2, 3, 4, 5, 6, 7, 8};
    nist_sig_seed(seed);
    prng_seed();

    quat_ideal_t ideal;
    quat_ideal_init(&ideal);
    ibz_set_from_str(&ideal.norm, N_hex, 16);
    ibz_set_from_str(&ideal.x, x_hex, 16);
    ibz_set_from_str(&ideal.y, y_hex, 16);

    /* Inspect quat_qlapoty_initialize_bounds directly on the reduced ideal */
    quat_ideal_t small;
    quat_alg_elem_t smallest, gen;
    quat_ideal_init(&small);
    quat_alg_elem_init(&smallest);
    quat_alg_elem_init(&gen);
    quat_ideal_shortest_equivalent(NULL, &smallest, &small, &ideal);
    ibz_set_bound(&small.norm, ibz_bitsize(&QUATALG_PINFTY.p) / 2 + 10);
    quat_ideal_odd_inert_gen(&gen, &small);
    ibz_set_bound(&gen.coord.v[0], ibz_get_bound(&small.norm));
    ibz_set_bound(&gen.coord.v[1], ibz_get_bound(&small.norm));
    ibz_set_bound(&gen.coord.v[2], 2);
    ibz_set_bound(&gen.coord.v[3], 1);
    ibz_set_bound(&gen.denom, 3);

    ibz_mat_2x2_t Li;
    ibz_mat_2x2_init(&Li);
    quat_qlapoty_gen_to_dim2_lattice(&Li, NULL, &gen, &small.norm);
    ibz_t tmp;
    ibz_init(&tmp);
    ibz_copy(&tmp, &Li.m[0][0]); ibz_copy(&Li.m[0][0], &Li.m[0][1]); ibz_copy(&Li.m[0][1], &tmp);
    ibz_copy(&tmp, &Li.m[1][0]); ibz_copy(&Li.m[1][0], &Li.m[1][1]); ibz_copy(&Li.m[1][1], &tmp);
    quat_lll_dim2_short_basis(&Li, &Li, ibz_get_bound(&small.norm) + 2);

    ibz_t li_before, li_after, twoe, q, r;
    ibz_init(&li_before); ibz_init(&li_after); ibz_init(&twoe); ibz_init(&q); ibz_init(&r);
    ibz_sum_two_squares(&li_before, &Li.m[0][0], &Li.m[1][0]);
    ibz_mul_2exp(&twoe, &ibz_const_one, QUAT_qlapoty_used_power_of_two);

    ibz_vec_2_t ab, omega;
    ibz_vec_2_init(&ab); ibz_vec_2_init(&omega);
    uint32_t f_and_big[2] = {0, 0};
    quat_qlapoty_initialize_bounds(&ab, &omega, &gen, f_and_big, &small.norm, &Li, &twoe);
    *out_h = f_and_big[0];
    ibz_sum_two_squares(&li_after, &omega.v[0], &omega.v[1]);

    ibz_t five2h, five;
    ibz_init(&five2h); ibz_init(&five);
    ibz_set(&five, 5, 4);
    ibz_set(&five2h, 1, 2);
    for (uint32_t i = 0; i < 2 * f_and_big[0]; i++)
        ibz_mul(&five2h, &five2h, &five);
    ibz_div(&tmp, &r, &li_before, &five2h);
    ibz_div(&q, &r, &li_after, &tmp);
    if (ibz_bitsize(&q) <= 63) {
        ibz_t qhi;
        ibz_init(&qhi);
        ibz_div_2exp(&qhi, &q, 32);
        *out_ratio_val = ((uint64_t)(uint32_t)ibz_get(&qhi) << 32) | (uint64_t)(uint32_t)ibz_get(&q);
    } else {
        *out_ratio_val = 0ULL;
    }
    *out_ratio_bits = (uint64_t)ibz_bitsize(&q);

    /* Call full quat_qlapoty on ideal */
    quat_alg_elem_t beta1, theta;
    ibz_t d1;
    quat_alg_elem_init(&beta1); quat_alg_elem_init(&theta); ibz_init(&d1);
    nist_sig_seed(seed);
    prng_seed();
    int ret = quat_qlapoty(&beta1, &d1, &theta, &ideal);
    *out_norm_eq_ok = 0;
    if (ret) {
        ibz_t nnum, nden, prod;
        ibz_init(&nnum); ibz_init(&nden); ibz_init(&prod);
        quat_alg_norm(&nnum, &nden, &beta1, &QUATALG_PINFTY);
        ibz_mul(&prod, &d1, &ideal.norm);
        if (ibz_is_one(&nden) && ibz_cmp(&nnum, &prod) == 0
            && ibz_cmp(&d1, &twoe) < 0 && ibz_cmp(&d1, &ibz_const_zero) > 0) {
            *out_norm_eq_ok = 1;
        }
    }
    return ret;
}

__attribute__((visibility("default")))
int sq25_test_dim2id2iso(const char *N_hex, const char *x_hex, const char *y_hex)
{
    unsigned char seed[48] = {1, 2, 3, 4, 5, 6, 7, 8};
    nist_sig_seed(seed);
    prng_seed();

    quat_ideal_t ideal;
    quat_ideal_init(&ideal);
    ibz_set_from_str(&ideal.norm, N_hex, 16);
    ibz_set_from_str(&ideal.x, x_hex, 16);
    ibz_set_from_str(&ideal.y, y_hex, 16);

    quat_alg_elem_t beta1;
    ibz_t d1;
    ec_curve_t codomain;
    ec_basis_t basis;
    quat_alg_elem_init(&beta1);
    ibz_init(&d1);
    ec_curve_init(&codomain);
    return dim2id2iso_ideal_to_isogeny_qlapoty(&beta1, &d1, &codomain, &basis, &ideal);
}
"""


def norm_ws(text: str) -> str:
    return (
        re.sub(r"[\s\x00-\x1f]+", "", text)
        .replace("\u2019", "'")
        .replace("\u2032", "'")
        .replace("\u2212", "-")
    )


def tonelli(n: int, mod: int) -> int | None:
    n %= mod
    if n == 0:
        return 0
    if pow(n, (mod - 1) // 2, mod) != 1:
        return None
    if mod % 4 == 3:
        return pow(n, (mod + 1) // 4, mod)
    q, s = mod - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while pow(z, (mod - 1) // 2, mod) != mod - 1:
        z += 1
    m, c, t, r = s, pow(z, q, mod), pow(n, q, mod), pow(n, (q + 1) // 2, mod)
    while t != 1:
        i, tt = 1, (t * t) % mod
        while tt != 1:
            tt = (tt * tt) % mod
            i += 1
        b = pow(c, 1 << (m - i - 1), mod)
        m = i
        c = (b * b) % mod
        t = (t * c) % mod
        r = (r * b) % mod
    return r


def lift_sqrt_mod_pk(val: int, r0: int, prime: int, k: int) -> int:
    r, mod = r0 % prime, prime
    for _ in range(1, k):
        diff = ((val - r * r) // mod) % prime
        r = r + ((diff * pow(2 * r, -1, prime)) % prime) * mod
        mod *= prime
    return r % mod


def is_prime(n: int) -> bool:
    if n < 2:
        return False
    for q in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == q:
            return True
        if n % q == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23):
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


def gauss_reduce_2d(v1: tuple[int, int], v2: tuple[int, int]) -> tuple[tuple[int, int], tuple[int, int]]:
    def nrm(v: tuple[int, int]) -> int:
        return v[0] * v[0] + v[1] * v[1]

    def dot(u: tuple[int, int], v: tuple[int, int]) -> int:
        return u[0] * v[0] + u[1] * v[1]

    if nrm(v1) > nrm(v2):
        v1, v2 = v2, v1
    while True:
        q = round(dot(v1, v2) / nrm(v1))
        v2 = (v2[0] - q * v1[0], v2[1] - q * v1[1])
        if nrm(v2) >= nrm(v1):
            return v1, v2
        v1, v2 = v2, v1


def build_high_v5_ideal(h: int, target_bits: int = 152, seed: int = 1) -> tuple[int, int, int]:
    """Construct a valid ~152-bit odd inert O0-ideal (N, x, y) for p324_3 with 5^h | N
    and shortest vector (s0, t0) of L_i having v_5(gcd(s0, t0)) == h and b - a <= log_2(N)^2."""
    rng = random.Random(seed)
    five_h = 5**h
    m_bits = target_bits - int(math.log2(five_h))
    while True:
        M = rng.randrange(1 << (m_bits - 1), 1 << m_bits) | 1
        if M % 5 == 0 or not is_prime(M):
            continue
        N = five_h * M
        target_s = max(3, int(math.isqrt(N // (100 * five_h * five_h))))
        s1 = rng.randrange(max(1, target_s // 2), max(3, target_s)) | 1
        t1 = (rng.randrange(max(1, target_s // 2), max(3, target_s)) // 2) * 2
        if math.gcd(s1, t1) != 1 or (s1 % 5 == 0 and t1 % 5 == 0):
            continue
        S = s1 * s1 + t1 * t1
        u_m = tonelli((-P324_3 * pow(S, -1, M)) % M, M)
        if u_m is None:
            continue
        u = u_m if (u_m & 1) else (u_m + M)
        a_m, b_m = (-t1 * u) % (4 * M), (s1 * u) % (4 * M)
        a_5 = 2 + 5 * rng.randrange(five_h // 5)
        b_5 = lift_sqrt_mod_pk((-P324_3 - a_5 * a_5) % five_h, 2, 5, h)
        inv_4m = pow(4 * M, -1, five_h)
        a = a_m + 4 * M * (((a_5 - a_m) * inv_4m) % five_h)
        b = b_m + 4 * M * (((b_5 - b_m) * inv_4m) % five_h)
        x, y = (a // 2) % N, ((b - 1) // 2) % N
        a2, b2 = 2 * x, 2 * y + 1
        assert (a2 * a2 + b2 * b2 + P324_3) % (4 * N) == 0
        g = math.gcd(a2, 4 * N)
        n4div = (4 * N) // g
        c = (-b2 * pow(a2 // g, -1, n4div)) % n4div
        v1, _ = gauss_reduce_2d((n4div, 0), (c, g))
        gv = math.gcd(abs(v1[0]), abs(v1[1]))
        v5 = 0
        while gv % 5 == 0 and gv > 0:
            gv //= 5
            v5 += 1
        li = v1[0] * v1[0] + v1[1] * v1[1]
        if v5 == h and (2 * N) // li < N.bit_length() ** 2:
            return N, x, y


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    hashes = {rel: hashlib.sha256((SOURCE / rel).read_bytes()).hexdigest() for rel in PINNED}
    texts = {rel: (SOURCE / rel).read_text(encoding="utf-8") for rel in PINNED}

    qlapoty = texts["quaternion/ref/lvlx/qlapoty.c"]
    dim2id2iso = texts["id2iso/ref/lvlx/dim2id2iso.c"]

    buggy_loop = (
        "            for (uint32_t i = 1; i < f_and_big_interval[0]; i++) {\n"
        "                ibz_vec_2_gaussian_mul((ibz_vec_2_t *)&fivevec.coord.v[0],\n"
        "                                       (ibz_vec_2_t *)&fivevec.coord.v[0],\n"
        "                                       (ibz_vec_2_t *)&fivevec.coord.v[0]);\n"
        "            }"
    )
    checks: dict[str, bool] = {
        "pinned_sources": hashes == PINNED,
        "c_qlapoty_squares_fivevec_in_loop": buggy_loop in qlapoty,
        "c_dim2id2iso_aborts_on_qlapoty_failure": (
            'if (!ret) {\n        fprintf(stderr, "Qlapoty failed.' in dim2id2iso
            and "abort();" in dim2id2iso
        ),
        "additional_implementations_share_qlapoty_and_dim2id2iso": all(
            (PACKAGE / "Additional_Implementations" / tree / "src" / rel).read_bytes()
            == (SOURCE / rel).read_bytes()
            for tree in ("broadwell", "arm64")
            for rel in PINNED
        ),
    }

    result: dict = {
        "id": "SQIsign-25",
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
        p88 = norm_ws(
            subprocess.run(
                ["pdftotext", "-layout", "-f", "88", "-l", "88", str(SPEC), "-"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
        )
        checks["spec_sha256_pinned"] = hashlib.sha256(SPEC.read_bytes()).hexdigest() == SPEC_SHA256
        checks["spec_alg_4_147_divide_minima_specifies_2_pm_i_to_power_h"] = (
            "Algorithm4.147DivideMinima" in p88
            and "(2+i)·(s0+it0),γ←(2+i)·β" in p88
            and "8:s'0+it'0←(2-i)h·(s'0+it'0),γI←(2-i)h·βI" in p88
        )

        ideals = {
            h: build_high_v5_ideal(h, target_bits=152, seed=100 + h)
            for h in (2, 3, 4, 5, 6, 7, 8, 9, 10)
        }

        with tempfile.TemporaryDirectory(prefix="sqisign-25-") as tmp:
            td = Path(tmp)
            src_unmod = td / "unmod"
            src_fixed = td / "fixed"
            shutil.copytree(REF, src_unmod)
            shutil.copytree(REF, src_fixed)

            qp = src_fixed / "src/quaternion/ref/lvlx/qlapoty.c"
            fixed_loop = (
                "            ibz_vec_2_t fivebase;\n"
                "            ibz_vec_2_init(&fivebase);\n"
                "            ibz_vec_2_copy(&fivebase, (ibz_vec_2_t *)&fivevec.coord.v[0]);\n"
                "            for (uint32_t i = 1; i < f_and_big_interval[0]; i++) {\n"
                "                ibz_vec_2_gaussian_mul((ibz_vec_2_t *)&fivevec.coord.v[0],\n"
                "                                       (ibz_vec_2_t *)&fivevec.coord.v[0],\n"
                "                                       &fivebase);\n"
                "            }"
            )
            qs = qp.read_text(encoding="utf-8")
            assert qs.count(buggy_loop) == 1
            qp.write_text(qs.replace(buggy_loop, fixed_loop, 1), encoding="utf-8")

            drv = td / "driver.c"
            drv.write_text(DRIVER, encoding="utf-8")

            dry = subprocess.run(
                ["make", "--no-print-directory", "-n", "-B", "-C", str(SCHEME), "lib/p324_3.so"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            base_cmd = shlex.split(next(l for l in dry.stdout.splitlines() if " -shared " in l))

            def build_so(tree_dir: Path, out_so: Path) -> Path:
                c = [tok.replace("submission/SQIsign/Reference_Implementation", str(tree_dir)) for tok in base_cmd]
                c[c.index("-o") + 1] = str(out_so)
                c.insert(c.index("-lm"), f"-I{tree_dir}/src/quaternion/ref/lvlx")
                c.insert(c.index("-lm"), str(drv))
                comp = subprocess.run(c, cwd=SCHEME, capture_output=True, text=True)
                if comp.returncode:
                    raise RuntimeError(comp.stdout + comp.stderr)
                return out_so

            so_unmod = td / "p324_3_unmod.so"
            so_fixed = td / "p324_3_fixed.so"
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(build_so, src_unmod, so_unmod)
                f2 = pool.submit(build_so, src_fixed, so_fixed)
                f1.result()
                f2.result()

            def run_suite(so_path: Path) -> dict[int, dict]:
                lib = ctypes.CDLL(str(so_path))
                lib.sq25_test_ideal.argtypes = [
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                    ctypes.POINTER(ctypes.c_uint32),
                    ctypes.POINTER(ctypes.c_uint64),
                    ctypes.POINTER(ctypes.c_uint64),
                    ctypes.POINTER(ctypes.c_uint32),
                ]
                lib.sq25_test_ideal.restype = ctypes.c_int
                rows: dict[int, dict] = {}
                # Suppress qlapoty stderr failure message during controlled calls
                devnull = os.open(os.devnull, os.O_WRONLY)
                saved_err = os.dup(2)
                try:
                    os.dup2(devnull, 2)
                    for h, (N, x, y) in ideals.items():
                        oh = ctypes.c_uint32()
                        oval = ctypes.c_uint64()
                        obits = ctypes.c_uint64()
                        oeq = ctypes.c_uint32()
                        ret = lib.sq25_test_ideal(
                            f"{N:x}".encode(),
                            f"{x:x}".encode(),
                            f"{y:x}".encode(),
                            ctypes.byref(oh),
                            ctypes.byref(oval),
                            ctypes.byref(obits),
                            ctypes.byref(oeq),
                        )
                        rows[h] = {
                            "N_bits": N.bit_length(),
                            "observed_h": int(oh.value),
                            "norm_fivevec_val": int(oval.value),
                            "norm_fivevec_bits": int(obits.value),
                            "expected_5_pow_h": 5**h,
                            "expected_buggy_bits": (5 ** (1 << (h - 1))).bit_length(),
                            "quat_qlapoty_ret": int(ret),
                            "norm_eq_verified": bool(oeq.value),
                        }
                finally:
                    os.dup2(saved_err, 2)
                    os.close(saved_err)
                    os.close(devnull)
                return rows

            def run_dim2id2iso_h7(so_path: Path) -> dict:
                N, x, y = ideals[7]
                code = (
                    "import ctypes, os, sys; "
                    "os.dup2(os.open(os.devnull, os.O_WRONLY), 2); "
                    "lib = ctypes.CDLL(sys.argv[1]); "
                    "lib.sq25_test_dim2id2iso.argtypes = [ctypes.c_char_p]*3; "
                    "lib.sq25_test_dim2id2iso.restype = ctypes.c_int; "
                    "rc = lib.sq25_test_dim2id2iso(sys.argv[2].encode(), sys.argv[3].encode(), sys.argv[4].encode()); "
                    "sys.exit(0 if rc == 1 else 2)"
                )
                proc = subprocess.run(
                    [sys.executable, "-c", code, str(so_path), f"{N:x}", f"{x:x}", f"{y:x}"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                return {
                    "returncode": proc.returncode,
                    "sigabrt": proc.returncode == -signal.SIGABRT,
                }

            unmod_rows = run_suite(so_unmod)
            fixed_rows = run_suite(so_fixed)
            id2iso_unmod = run_dim2id2iso_h7(so_unmod)
            id2iso_fixed = run_dim2id2iso_h7(so_fixed)

        mid_hs = (4, 5, 6)
        high_hs = (7, 8, 9, 10)
        checks.update({
            "h2_control_coincidentally_matches_norm_25_and_succeeds": (
                unmod_rows[2]["observed_h"] == 2
                and unmod_rows[2]["norm_fivevec_val"] == 25
                and unmod_rows[2]["quat_qlapoty_ret"] == 1
                and fixed_rows[2]["norm_fivevec_val"] == 25
                and fixed_rows[2]["quat_qlapoty_ret"] == 1
            ),
            "h3_unmodified_computes_norm_625_instead_of_125": (
                unmod_rows[3]["observed_h"] == 3
                and unmod_rows[3]["norm_fivevec_val"] == 625
                and unmod_rows[3]["quat_qlapoty_ret"] == 1
                and fixed_rows[3]["norm_fivevec_val"] == 125
                and fixed_rows[3]["quat_qlapoty_ret"] == 1
            ),
            "h4_to_h6_unmodified_pass_with_inflated_norms_confirming_h7_threshold": all(
                unmod_rows[h]["observed_h"] == h
                and unmod_rows[h]["norm_fivevec_bits"] == unmod_rows[h]["expected_buggy_bits"]
                and (h == 6 or unmod_rows[h]["norm_fivevec_val"] == 5 ** (1 << (h - 1)))
                and unmod_rows[h]["quat_qlapoty_ret"] == 1
                and unmod_rows[h]["norm_eq_verified"]
                and fixed_rows[h]["observed_h"] == h
                and fixed_rows[h]["norm_fivevec_val"] == 5**h
                and fixed_rows[h]["quat_qlapoty_ret"] == 1
                and fixed_rows[h]["norm_eq_verified"]
                for h in mid_hs
            ),
            "h7_to_h10_unmodified_quat_qlapoty_fails_4_of_4_with_doubly_exponential_norms": all(
                unmod_rows[h]["observed_h"] == h
                and unmod_rows[h]["norm_fivevec_bits"] == unmod_rows[h]["expected_buggy_bits"]
                and unmod_rows[h]["quat_qlapoty_ret"] == 0
                for h in high_hs
            ),
            "h7_to_h10_fixed_quat_qlapoty_succeeds_4_of_4_with_exact_5_pow_h_norms": all(
                fixed_rows[h]["observed_h"] == h
                and fixed_rows[h]["norm_fivevec_val"] == 5**h
                and fixed_rows[h]["quat_qlapoty_ret"] == 1
                and fixed_rows[h]["norm_eq_verified"]
                for h in high_hs
            ),
            "h7_dim2id2iso_aborts_unmodified_and_succeeds_fixed": (
                id2iso_unmod["sigabrt"] and id2iso_fixed["returncode"] == 0
            ),
        })

        result.update(
            status="PASS" if all(checks.values()) else "FAIL",
            checks=checks,
            measurements={
                "unmodified": {str(k): v for k, v in unmod_rows.items()},
                "fixed_base_mul": {str(k): v for k, v in fixed_rows.items()},
                "dim2id2iso_h7_unmodified": id2iso_unmod,
                "dim2id2iso_h7_fixed": id2iso_fixed,
            },
            evidence=(
                "Pinned source inspection across Reference_Implementation, broadwell, and arm64 confirms "
                "qlapoty.c:267-271 repeatedly squares fivevec (computing (2 +/- i)^(2^(h-1)) instead of "
                "(2 +/- i)^h as specified in Algorithm 4.147; qlapoty.c:247 allows h <= 13 for ~152-bit "
                "p324_3 ideals). Direct calls into unmodified p324_3 on valid ~152-bit odd inert O_0-ideals "
                "confirm norm(fivevec) = 625 = 5^4 instead of 125 = 5^3 at h = 3, inflated norms "
                "(5^8, 5^16, 5^32: 19/38/75 bits) that still pass quat_qlapoty 3/3 at h = 4, 5, 6, and "
                "doubly-exponential norm bit lengths 149/298/595/1189 establishing the exact failure "
                "threshold at h >= 7 (4/4 quat_qlapoty failures ret = 0 at h = 7, 8, 9, 10 and SIGABRT in "
                "dim2id2iso_ideal_to_isogeny_qlapoty at dim2id2iso.c:40 on h = 7), whereas multiplying by "
                "the saved base (2 +/- i) succeeds 4/4 with exact 5^h norms and returns 1 cleanly from "
                "dim2id2iso_ideal_to_isogeny_qlapoty."
            ),
            limitations=[
                "Unreachable from verifier inputs: IdealToIsogeny / quat_qlapoty is only invoked during KeyGen (keygen.c:37) and Sign (~2 calls per signature: commitment at sign.c:25 and response at sign.c:327) on internally sampled ideals driven by fresh signer randomness.",
                "Heuristically, hitting 5^h | N and v_5(gcd(s_0, t_0)) >= 7 occurs with probability O(5^-2h) (~2^-32.5 at h = 7, with an unknown constant and unsteerable random ideals), and failure terminates fail-closed via abort() at dim2id2iso.c:40 with no forgery or secret leakage.",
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
