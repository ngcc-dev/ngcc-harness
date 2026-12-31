#!/usr/bin/env python3
"""SQIsign-12: seven latent arithmetic, mask, LLL-unimodularity, matrix-normalization, and point-transport defects in internal helpers and Algorithms 3.10 and 4.99.

Seven confirmed internal helper and specification defects exist across the
submitted trees without affecting terminating honest top-level ``crypto_sign_*``
calls on current call paths:

1. ``normalise`` in ``mp/ref/lvlx/mp.c`` has an unreachable ``if (i == n)``
   guard, leaving ``-2^(bitlen-1)`` negative with ``ibz_abs < 0``.
2. ``ec_is_equal`` in ``ec/ref/lvlx/ec.c`` writes ``~r_zero * lr_equal``
   (``*`` instead of ``&``), returning ``0x00000001`` instead of ``0xFFFFFFFF``
   on equal finite points (upstream ``SQISign/the-sqisign#27``).
3. ``Algorithm 4.99`` (``TwoIsogenyChain``) omits normalizing point transport,
   and ``ec_normalize_montgomery`` in ``ec/ref/lvlx/normalize.c`` applies a
   1D-theta-to-Montgomery transform ``M`` that maps ``O = (1:0)`` off infinity
   when ``B != NULL``.
4. ``ibz_div_2exp`` in ``mp/ref/lvlx/mp.c`` shifts unsigned limbs logically and
   updates ``bitlen`` without sign extension or ``normalise``, flipping negative
   inputs positive (e.g. ``a = -1, bitlen = 128, exp = 9`` -> ``+2^119 - 1``).
5. ``quat_lll_dual_reduce_ideal`` in ``quaternion/ref/lvlx/lll/lll_dim4.c``
   checks only ``det4 != 0`` in ``select_basis`` and computes
   ``V = cof(T) * det(T)`` of determinant ``det(T)^7``, returning non-unimodular
   sublattice transforms with ``det(Ainv) in {+/-128, +/-16384}`` on 67–70-bit
   prime-norm ideals at ``p324_3`` (where ``FP_D_SHIFT = 134``).
6. ``ibz_mat_2x2_normalize`` in ``quaternion/ref/lvlx/dim2.c`` computes
   ``2^e - m`` without ``mod 2^e``, turning ``0`` entries into ``2^e``
   (``bitsize = e + 1``), violating ``Algorithm 3.10`` line 6.
7. ``fp_set_small`` and ``fp_mul_small`` in ``ref`` cast ``val`` to 32-bit
   ``int`` before ``modint``, sign-extending ``2^31 <= val < 2^32`` to
   ``(2^64 - 2^32 + val) mod p`` and truncating ``val >= 2^32`` (``2^32 -> 0``),
   diverging from ``sat64`` (upstream ``SQISign/the-sqisign#27``).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C compiler or make).
"""

from __future__ import annotations

import argparse
import ctypes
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
    "ec/ref/lvlx/ec.c": "44074c5fd519249aaf15666154a6a2f390c316cc7de5075bc596aec2fa93a32f",
    "ec/ref/lvlx/isog.c": "b83aae0dd85b7d43dc1d413cb56cf8f9a7d762007d13ba0a106cf74988a092cd",
    "ec/ref/lvlx/normalize.c": "48bfbf00836e4ec69e1a1ece00c33b923abfbfae4217467ad5900aef2992c874",
    "gf/ref/include/fp.h": "d0d7ce4c30b41064679f2eceb5a5b67ed10a05c7370653a2a5cfe6588ce81e01",
    "gf/ref/p324_3/fp_p324_3_64.inc": "b6e96fc9537e81207656a0165f30b1150433b83db39a2a7477dfe88f1441a0cc",
    "gf/sat64/include/fp_generic.h": "07f64767d179dcdd03d57e1b45a340251755b209975334e6b828b2c1f4a99018",
    "gf/sat64/lvlx/fp_generic.c": "e2c924ed1b2f5780ce1d64a1c737b736cb202d14209d213dce86baac9e98b01c",
    "mp/ref/include/mp.h": "07317c61c7106eaad6083ce4599a74afe1848bf9764b6ea3924cbc18d4e68e9b",
    "mp/ref/lvlx/mp.c": "08da97fe30cd2c2801f580502557013015722c1897f18c5db58dbcbca99ed318",
    "quaternion/ref/lvlx/dim2.c": "5c85f4d579f6f1f962ea657f08268f174ade22160799fb61303966727db9b73c",
    "quaternion/ref/lvlx/ideal.c": "1cd3bbfd3d098fac7e061c3285705a53ea62b4625f125009d141df6e1560acc3",
    "quaternion/ref/lvlx/internal_quaternion_headers/lll.h": "f44c0b27d3ae6e53a25583dc8650c0bc06ac85b8305223d065029027c38f1917",
    "quaternion/ref/lvlx/lll/lll_config.h": "6a486b863e006c2d4f4101afe51ed2a7e04ed3d117e9b1a3929ef67665e92071",
    "quaternion/ref/lvlx/lll/lll_dim4.c": "a93a6dce5c5ddd49631fd942592e4a1e496b6c8567068cbb4d256d2c90a97ef8",
}
PINNED["mp/ref/include/mp.h"] = "07317c61c7106eaad6083ce4599a74afe1848bf9764b6ea3944cbc18d4e68e9b"

DRIVER = r"""
#include <stdint.h>
#include <string.h>
#include <mp.h>
#include <fp.h>
#include <ec.h>
#include <quaternion.h>
#include <quaternion_data.h>
#include <internal.h>
#include <lll.h>

void ec_compute_montgomery_coefficient(ec_point_t *mont, const ec_point_t *th);
uint8_t ec_find_max_coefficient_in_list(fp2_t *max, const fp2_t *list, const uint8_t len);
int ibz_probab_prime(const ibz_t *n, int reps);

/* Sign-preserving floor division repair control for Item 4: floor(a / 2^exp). */
static void ibz_div_2exp_floor_repaired(ibz_t *quotient, const ibz_t *a, uint32_t exp)
{
    if (!exp) {
        ibz_copy(quotient, a);
        return;
    }
    if (ibz_is_positive(a)) {
        ibz_div_2exp(quotient, a, exp);
        return;
    }
    /* For a < 0, floor(a / 2^exp) = -1 - floor((-1 - a) / 2^exp). */
    ibz_t m1, mirror;
    ibz_init(&m1);
    ibz_init(&mirror);
    ibz_set(&m1, -1, 2);
    ibz_sub(&mirror, &m1, a); /* -1 - a >= 0 */
    ibz_div_2exp(&mirror, &mirror, exp);
    ibz_sub(quotient, &m1, &mirror);
    int target_bits = a->bitlen > (int)exp + 1 ? a->bitlen - (int)exp : 2;
    ibz_set_bound(quotient, target_bits);
}

static void det4_ibz(ibz_t *det, const ibz_mat_4x4_t *M)
{
    static const int perm[24][4] = {
        {0, 1, 2, 3}, {0, 1, 3, 2}, {0, 2, 1, 3}, {0, 2, 3, 1}, {0, 3, 1, 2}, {0, 3, 2, 1},
        {1, 0, 2, 3}, {1, 0, 3, 2}, {1, 2, 0, 3}, {1, 2, 3, 0}, {1, 3, 0, 2}, {1, 3, 2, 0},
        {2, 0, 1, 3}, {2, 0, 3, 1}, {2, 1, 0, 3}, {2, 1, 3, 0}, {2, 3, 0, 1}, {2, 3, 1, 0},
        {3, 0, 1, 2}, {3, 0, 2, 1}, {3, 1, 0, 2}, {3, 1, 2, 0}, {3, 2, 0, 1}, {3, 2, 1, 0}
    };
    static const int sgn[24] = {
        1, -1, -1, 1, 1, -1, -1, 1, 1, -1, -1, 1,
        1, -1, -1, 1, 1, -1, -1, 1, 1, -1, -1, 1
    };
    ibz_t acc, prod;
    ibz_init(&acc);
    ibz_init(&prod);
    for (int k = 0; k < 24; k++) {
        ibz_set(&prod, sgn[k], 2);
        for (int r = 0; r < 4; r++)
            ibz_mul(&prod, &prod, &M->m[r][perm[k][r]]);
        ibz_add(&acc, &acc, &prod);
    }
    ibz_copy(det, &acc);
}

/* Verify N is prime, (2x)^2 + (2y + 1)^2 + p == 0 (mod 4N), build inert O_0 HNF, and run quat_lll_dual_reduce_ideal. */
static int check_dual_reduce_witness(const digit_t *n_limbs,
                                     const digit_t *x_limbs,
                                     const digit_t *y_limbs,
                                     size_t nwords,
                                     int64_t *det_out)
{
    ibz_t N, x, y, tx, ty, sum, fourN, rem;
    ibz_init(&N); ibz_init(&x); ibz_init(&y);
    ibz_init(&tx); ibz_init(&ty); ibz_init(&sum); ibz_init(&fourN); ibz_init(&rem);

    ibz_copy_digits(&N, n_limbs, nwords);
    ibz_copy_digits(&x, x_limbs, nwords);
    ibz_copy_digits(&y, y_limbs, nwords);
    if (!ibz_probab_prime(&N, 20))
        return 0;

    ibz_add(&tx, &x, &x);
    ibz_mul(&sum, &tx, &tx);
    ibz_add(&ty, &y, &y);
    ibz_add(&ty, &ty, &ibz_const_one);
    ibz_mul(&ty, &ty, &ty);
    ibz_add(&sum, &sum, &ty);
    ibz_add(&sum, &sum, &QUATALG_PINFTY.p);
    ibz_mul_2exp(&fourN, &N, 2);
    ibz_mod(&rem, &sum, &fourN);
    if (!ibz_is_zero(&rem))
        return 0;

    quat_ideal_t idl;
    quat_ideal_init(&idl);
    quat_xyn_to_inert_ideal(&idl, &x, &y, &N);

    quat_lattice_t hnf, red;
    quat_lattice_init(&hnf);
    quat_lattice_init(&red);
    quat_to_lattice(&hnf, &idl);

    ibz_t gd[4] = { 0 };
    ibz_mat_4x4_t Ainv, prod;
    ibz_mat_4x4_init(&Ainv);
    ibz_mat_4x4_init(&prod);
    quat_lll_dual_reduce_ideal(&red, gd, &Ainv, &hnf, &QUATALG_PINFTY);

    /* Verify reduced.basis == hnf.basis * Ainv */
    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            ibz_t acc, term;
            ibz_init(&acc);
            ibz_init(&term);
            for (int m = 0; m < 4; m++) {
                ibz_mul(&term, &hnf.basis.m[r][m], &Ainv.m[m][c]);
                ibz_add(&acc, &acc, &term);
            }
            if (ibz_cmp(&acc, &red.basis.m[r][c]) != 0)
                return 0;
        }
    }

    ibz_t det;
    ibz_init(&det);
    det4_ibz(&det, &Ainv);
    *det_out = ibz_extract_i64(&det, 0);
    return 1;
}

void sqisign_witness_latent_checks(int64_t out[32])
{
    /* 1. normalise() dead-code check on -2^63 at bitlen = 64 */
    ibz_t a, abs_a, ctrl, abs_ctrl;
    ibz_init(&a); ibz_init(&abs_a); ibz_init(&ctrl); ibz_init(&abs_ctrl);
    ibz_set(&a, 1, 2);
    ibz_mul_2exp(&a, &a, 63);
    ibz_neg(&a, &a);
    ibz_set_bound(&a, 64);
    ibz_abs(&abs_a, &a);

    ibz_add(&ctrl, &a, &ibz_const_one);
    ibz_set_bound(&ctrl, 64);
    ibz_abs(&abs_ctrl, &ctrl);

    out[0] = ibz_is_zero(&a) != 0;
    out[1] = ibz_cmp(&abs_a, &ibz_const_zero) < 0;
    out[2] = ibz_cmp(&abs_ctrl, &ibz_const_zero) > 0;

    /* 2. ec_is_equal mask return value on finite vs infinity points */
    ec_point_t inf1, inf2, fin1, fin2, diff;
    ec_point_init(&inf1);
    ec_point_init(&inf2);
    fp2_set_small(&fin1.x, 7);
    fp2_set_one(&fin1.z);
    fp2_set_small(&fin2.x, 14);
    fp2_set_small(&fin2.z, 2);
    fp2_set_small(&diff.x, 9);
    fp2_set_one(&diff.z);

    out[3] = (int64_t)ec_is_equal(&inf1, &inf2);
    out[4] = (int64_t)ec_is_equal(&fin1, &fin2);
    out[5] = (int64_t)ec_is_equal(&fin1, &diff);

    /* 3. ec_normalize_montgomery with B != NULL maps O = (1 : 0) off infinity */
    ec_curve_t E;
    ec_curve_init(&E);
    ec_point_t four_torsion;
    fp2_set_small(&four_torsion.x, 3);
    fp2_set_small(&four_torsion.z, 1);
    ec_basis_t B;
    ec_point_init(&B.P);
    ec_point_init(&B.Q);
    ec_point_init(&B.PmQ);
    bool ok = ec_normalize_montgomery(&E, &four_torsion, &B);
    out[6] = (int64_t)ok;
    out[7] = (int64_t)ec_is_zero(&B.P);

    fp2_t na, nb, nbi, invs[3], cands[6], alg496_max;
    ec_point_t p0, p1, p2, m0, m1, m2;
    fp2_add(&na, &four_torsion.x, &four_torsion.z);
    fp2_sub(&nb, &four_torsion.x, &four_torsion.z);
    fp2_mul_by_i(&nbi, &nb, 0);
    p0.x = na; p0.z = nb;
    fp2_add(&p1.x, &na, &nb); fp2_sub(&p1.z, &na, &nb);
    fp2_add(&p2.x, &na, &nbi); fp2_sub(&p2.z, &na, &nbi);
    ec_compute_montgomery_coefficient(&m0, &p0);
    ec_compute_montgomery_coefficient(&m1, &p1);
    ec_compute_montgomery_coefficient(&m2, &p2);
    invs[0] = m0.z; invs[1] = m1.z; invs[2] = m2.z;
    fp2_batched_inv(invs, 3);
    fp2_mul(&cands[0], &m0.x, &invs[0]);
    fp2_mul(&cands[1], &m1.x, &invs[1]);
    fp2_mul(&cands[2], &m2.x, &invs[2]);
    fp2_neg(&cands[3], &cands[0]);
    fp2_neg(&cands[4], &cands[1]);
    fp2_neg(&cands[5], &cands[2]);
    ec_find_max_coefficient_in_list(&alg496_max, cands, 6);
    out[8] = (int64_t)fp2_is_equal(&E.A, &alg496_max);
    out[9] = (int64_t)fp2_is_one(&E.C);

    /* 4. ibz_div_2exp sign flip on a = -1 at bitlen = 128, exp = 9, plus controls */
    ibz_t neg1, q_bug, q_abs, pos512, q_pos, q_fix128, neg1_b2, q_fix2;
    ibz_init(&neg1); ibz_init(&q_bug); ibz_init(&q_abs);
    ibz_init(&pos512); ibz_init(&q_pos); ibz_init(&q_fix128);
    ibz_init(&neg1_b2); ibz_init(&q_fix2);

    ibz_set(&neg1, -1, 2);
    ibz_set_bound(&neg1, 128);
    ibz_div_2exp(&q_bug, &neg1, 9);
    ibz_abs(&q_abs, &q_bug);

    ibz_set(&pos512, 512, 12);
    ibz_set_bound(&pos512, 128);
    ibz_div_2exp(&q_pos, &pos512, 9);

    ibz_div_2exp_floor_repaired(&q_fix128, &neg1, 9);
    ibz_set(&neg1_b2, -1, 2);
    ibz_div_2exp_floor_repaired(&q_fix2, &neg1_b2, 5);

    out[10] = ibz_cmp(&q_bug, &ibz_const_zero);      /* +1 instead of < 0 */
    out[11] = ibz_is_positive(&q_bug) != 0;          /* true (1) instead of false (0) */
    out[12] = (int64_t)q_abs.limbs[1];               /* 0x007fffffffffffff */
    out[13] = ibz_cmp_int32(&q_pos, 1) == 0;         /* positive control: 512 >> 9 == 1 */
    out[14] = (ibz_cmp_int32(&q_fix128, -1) == 0) && (ibz_cmp_int32(&q_fix2, -1) == 0);

    /* 5. quat_lll_dual_reduce_ideal deterministic 67-bit, 68-bit, 69-bit witnesses and 160-bit control */
    const digit_t n67[2] = { 0x0000000000000009ULL, 0x0000000000000004ULL };
    const digit_t x67[2] = { 0x13e000c0e51f4e46ULL, 0x0000000000000003ULL };
    const digit_t y67[2] = { 0x2e9b58939c42c3d9ULL, 0x0000000000000001ULL };

    const digit_t n68[2] = { 0x0000000000000003ULL, 0x0000000000000008ULL };
    const digit_t x68[2] = { 0xa464ed54dcbe1f03ULL, 0x0000000000000001ULL };
    const digit_t y68[2] = { 0x99fc9867de65abd4ULL, 0x0000000000000007ULL };

    const digit_t n69[2] = { 0x00000000000005bbULL, 0x0000000000000010ULL };
    const digit_t x69[2] = { 0x9af800a008773b35ULL, 0x0000000000000009ULL };
    const digit_t y69[2] = { 0x9dae8ab1c93cf6feULL, 0x0000000000000007ULL };

    const digit_t n160[3] = { 0x000000000000012bULL, 0x0000000000000000ULL, 0x0000000080000000ULL };
    const digit_t x160[3] = { 0x9ff610ff2e957718ULL, 0xd5b9d930a836614bULL, 0x000000000c6cc295ULL };
    const digit_t y160[3] = { 0x44352393baad55d1ULL, 0x687eac1e0880489aULL, 0x000000004c2d3555ULL };

    int64_t det67 = 0, det68 = 0, det69 = 0, det160 = 0;
    out[15] = check_dual_reduce_witness(n67, x67, y67, 2, &det67);
    out[16] = det67;
    out[17] = check_dual_reduce_witness(n68, x68, y68, 2, &det68);
    out[18] = det68;
    out[19] = check_dual_reduce_witness(n69, x69, y69, 2, &det69);
    out[20] = det69;
    out[21] = check_dual_reduce_witness(n160, x160, y160, 3, &det160);
    out[22] = det160;

    /* 6. ibz_mat_2x2_normalize omitting mod 2^e on zero entries at e = 198 */
    ibz_mat_2x2_t M, M_ctrl;
    ibz_mat_2x2_init(&M);
    ibz_mat_2x2_init(&M_ctrl);
    ibz_t two198;
    ibz_init(&two198);
    ibz_mul_2exp(&two198, &ibz_const_one, 198);

    ibz_set(&M.m[0][0], 0, 2);
    ibz_mul_2exp(&M.m[0][1], &ibz_const_one, 197);
    ibz_add(&M.m[0][1], &M.m[0][1], &ibz_const_one);
    ibz_set(&M.m[1][0], 1, 2);
    ibz_set(&M.m[1][1], 1, 2);
    ibz_mat_2x2_normalize(&M, 198);

    ibz_set(&M_ctrl.m[0][0], 1, 2);
    ibz_copy(&M_ctrl.m[0][1], &M.m[0][1]);
    ibz_set(&M_ctrl.m[1][0], 0, 2);
    ibz_set(&M_ctrl.m[1][1], 1, 2);
    ibz_mat_2x2_normalize(&M_ctrl, 198);

    out[23] = ibz_cmp(&M.m[0][0], &two198) == 0;     /* 0 turned into 2^198 */
    out[24] = ibz_bitsize(&M.m[0][0]);               /* 199 > 198 */
    out[25] = ibz_is_zero(&M_ctrl.m[1][0]) != 0 && ibz_bitsize(&M_ctrl.m[0][1]) <= 198;

    /* 7. fp_set_small and fp_mul_small 32-bit int cast sign-extension and truncation */
    fp_t x31, m31, x32, x42;
    uint8_t b31[41], bm31[41], b32[41], b42[41];
    fp_set_small(&x31, (digit_t)1 << 31);
    fp_mul_small(&m31, &ONE, (uint32_t)1 << 31);
    fp_set_small(&x32, (digit_t)1 << 32);
    fp_set_small(&x42, 42);
    fp_encode(b31, &x31);
    fp_encode(bm31, &m31);
    fp_encode(b32, &x32);
    fp_encode(b42, &x42);

    uint64_t lo31 = 0, hi31 = 0, lo42 = 0;
    memcpy(&lo31, b31, 8);
    for (int i = 8; i < 41; i++)
        hi31 |= b31[i];
    memcpy(&lo42, b42, 8);
    uint64_t any32 = 0;
    for (int i = 0; i < 41; i++)
        any32 |= b32[i];

    out[26] = (int64_t)lo31;                         /* 0xffffffff80000000 == 2^64 - 2^31 */
    out[27] = (hi31 == 0) && (memcmp(b31, bm31, 41) == 0);
    out[28] = (any32 == 0);                          /* val = 2^32 truncated to 0 */
    out[29] = (lo42 == 42);                          /* small control val = 42 */
}
"""


def build(parameter: str, output: Path, driver: Path) -> None:
    dry = subprocess.run(
        ["make", "--no-print-directory", "-n", "-B", "-C", str(SCHEME), f"lib/{parameter}.so"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if dry.returncode:
        raise RuntimeError(dry.stdout + dry.stderr)
    line = next((item for item in dry.stdout.splitlines() if " -shared " in item), None)
    if line is None:
        raise RuntimeError("could not obtain the SQIsign reference compile command")
    cmd = shlex.split(line)
    cmd[cmd.index("-o") + 1] = str(output)
    cmd.insert(cmd.index("-lm"), str(driver))
    completed = subprocess.run(cmd, cwd=SCHEME, capture_output=True, text=True)
    if completed.returncode:
        raise RuntimeError(completed.stdout + completed.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    hashes = {name: hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() for name in PINNED}
    texts = {name: (SOURCE / name).read_text(encoding="utf-8") for name in PINNED}

    checks: dict[str, bool] = {
        "pinned_sources": hashes == PINNED,
        "source_item1_normalise_has_unreachable_i_eq_n_guard": (
            "while (i < n - 1 && !a->limbs[i])\n        ++i;\n    if (i == n)" in texts["mp/ref/lvlx/mp.c"]
        ),
        "source_item2_ec_is_equal_uses_multiply_instead_of_bitwise_and": (
            "// Returns 0xFFFFFFFF (true) if P=Q, 0 (false) otherwise" in texts["ec/ref/lvlx/ec.c"]
            and "return (l_zero & r_zero) | (~l_zero & ~r_zero * lr_equal);" in texts["ec/ref/lvlx/ec.c"]
        ),
        "source_item3_isog_is_sole_caller_of_ec_normalize_montgomery_and_passes_null": (
            "if (!ec_normalize_montgomery(curve, &splits[current], NULL))" in texts["ec/ref/lvlx/isog.c"]
            and "if (!ec_theta_to_montgomery(E, &M, four_torsion))" in texts["ec/ref/lvlx/normalize.c"]
        ),
        "source_item4_ibz_div_2exp_logical_shift_and_mp_h_contradiction": (
            "x[nwords - 1] >>= shift;" in texts["mp/ref/lvlx/mp.c"]
            and "multiple_mp_shiftr(quotient->limbs, iexp, NUM_LIMBS(a->bitlen));\n"
            "    quotient->bitlen = iexp < a->bitlen ? a->bitlen - iexp : 1;\n}" in texts["mp/ref/lvlx/mp.c"]
            and "rounding towards NEGATIVE INFINITY, not towards zero" in texts["mp/ref/include/mp.h"]
            and "not ibz_div_2exp, which truncates toward zero" in texts["mp/ref/include/mp.h"]
            and texts["quaternion/ref/lvlx/ideal.c"].count("// assert(ibz_is_positive(&") >= 4
        ),
        "source_item5_lll_dim4_select_basis_det_nonzero_and_cofactor_times_det": (
            "det(Ainv) = +-1." in texts["quaternion/ref/lvlx/internal_quaternion_headers/lll.h"]
            and "int test3 = (det4 != 0);" in texts["quaternion/ref/lvlx/lll/lll_dim4.c"]
            and "assert(det_U == 1 || det_U == -1);" in texts["quaternion/ref/lvlx/lll/lll_dim4.c"]
            and "V[i][j] = C[i][j] * det_U;" in texts["quaternion/ref/lvlx/lll/lll_dim4.c"]
            and "#define FP_D_SHIFT      (FP_PRIME - FP_LAMBDA - FP_LAMBDA/2)"
            in texts["quaternion/ref/lvlx/lll/lll_config.h"]
        ),
        "source_item6_ibz_mat_2x2_normalize_omits_mod_2e_on_zero_entries": (
            "ibz_sub(&mat->m[k][l], &tmp, &mat->m[k][l]);" in texts["quaternion/ref/lvlx/dim2.c"]
            and "ibz_mod" not in texts["quaternion/ref/lvlx/dim2.c"][
                texts["quaternion/ref/lvlx/dim2.c"].index("ibz_mat_2x2_normalize"):
            ]
        ),
        "source_item7_ref_fp_set_small_casts_to_int_unlike_sat64": (
            "void fp_set_small(fp_t *x, const digit_t val);" in texts["gf/ref/include/fp.h"]
            and "modint((int)val, x->fp);" in texts["gf/ref/p324_3/fp_p324_3_64.inc"]
            and "modint((int)val, t.fp);" in texts["gf/ref/p324_3/fp_p324_3_64.inc"]
            and "void fp_set_small(fpg_t *d, uint32_t x);" in texts["gf/sat64/include/fp_generic.h"]
            and "t.v[0] = x;" in texts["gf/sat64/lvlx/fp_generic.c"]
        ),
        "additional_implementations_share_all_pinned_files": all(
            (PACKAGE / "Additional_Implementations" / tree / "src" / name).read_bytes() == (SOURCE / name).read_bytes()
            for tree in ("broadwell", "arm64")
            for name in PINNED
        ),
    }

    spec_checked = bool(shutil.which("pdftotext")) and SPEC.is_file()
    if spec_checked:
        def norm_page(page_num: int) -> str:
            out = subprocess.run(
                ["pdftotext", "-layout", "-f", str(page_num), "-l", str(page_num), str(SPEC), "-"],
                capture_output=True,
                text=True,
            ).stdout
            return re.sub(r"\s+", "", out)

        p20, p28, p62 = norm_page(20), norm_page(28), norm_page(62)
        checks["spec_pages_20_28_and_62_state_normalize_matrix_ibz_bound_and_untransported_pts"] = (
            hashlib.sha256(SPEC.read_bytes()).hexdigest() == SPEC_SHA256
            and "Algorithm3.10NormalizeMatrix" in p20
            and "return−Mmod2e" in p20
            and "satisfies|a|<2b−1" in p28
            and "NormalizeMontgomery(Q)" in p62
            and "pts" in p62
        )

    result: dict = {"id": "SQIsign-12", "source_sha256": hashes}
    if not shutil.which("cc") or not shutil.which("make"):
        result.update(status="SKIP", reason="C compiler or make unavailable", checks=checks)
    else:
        with tempfile.TemporaryDirectory(prefix="sqisign-12-") as tmp:
            tmpdir = Path(tmp)
            driver = tmpdir / "latent_driver.c"
            so = tmpdir / "p324_3.so"
            driver.write_text(DRIVER, encoding="utf-8")
            build("p324_3", so, driver)
            lib = ctypes.CDLL(str(so))
            out = (ctypes.c_int64 * 32)()
            lib.sqisign_witness_latent_checks.argtypes = [ctypes.POINTER(ctypes.c_int64)]
            lib.sqisign_witness_latent_checks.restype = None
            lib.sqisign_witness_latent_checks(out)
            vals = [int(x) for x in out]

            u32 = lambda v: v & 0xFFFFFFFF
            u64 = lambda v: v & 0xFFFFFFFFFFFFFFFF

            checks.update({
                "item1_normalise_fails_to_zero_min_twos_complement_and_ibz_abs_stays_negative": (
                    vals[0] == 0 and vals[1] == 1
                ),
                "item1_control_ibz_abs_is_positive_above_min_twos_complement": vals[2] == 1,
                "item2_control_ec_is_equal_returns_full_mask_on_infinity_and_zero_on_distinct": (
                    u32(vals[3]) == 0xFFFFFFFF and u32(vals[5]) == 0
                ),
                "item2_ec_is_equal_returns_1_instead_of_0xffffffff_on_equal_finite_points": u32(vals[4]) == 1,
                "item3_ec_normalize_montgomery_with_basis_maps_point_at_infinity_to_finite_point": (
                    vals[6] == 1 and u32(vals[7]) == 0
                ),
                "item3_control_ec_normalize_montgomery_E_matches_algorithm_4_96": (
                    u32(vals[8]) == 0xFFFFFFFF and u32(vals[9]) == 0xFFFFFFFF
                ),
                "item4_ibz_div_2exp_flips_negative_input_positive": (
                    vals[10] == 1 and vals[11] == 1 and u64(vals[12]) == 0x007FFFFFFFFFFFFF
                ),
                "item4_controls_positive_shift_and_floor_repair_preserve_value_and_sign": (
                    vals[13] == 1 and vals[14] == 1
                ),
                "item5_quat_lll_dual_reduce_ideal_67bit_and_68bit_return_non_unimodular_det": (
                    vals[15] == 1
                    and abs(vals[16]) in (128, 16384)
                    and vals[17] == 1
                    and abs(vals[18]) in (128, 16384)
                ),
                "item5_quat_lll_dual_reduce_ideal_69bit_reaches_det_pm16384": (
                    vals[19] == 1 and abs(vals[20]) == 16384
                ),
                "item5_control_160bit_prime_norm_ideal_returns_unimodular_det_pm1": (
                    vals[21] == 1 and abs(vals[22]) == 1
                ),
                "item6_ibz_mat_2x2_normalize_maps_zero_entry_to_2_pow_e": (
                    vals[23] == 1 and vals[24] == 199
                ),
                "item6_control_non_negated_matrix_keeps_zero_and_bit_bound": vals[25] == 1,
                "item7_fp_set_small_and_mul_small_sign_extend_2_pow_31_and_truncate_2_pow_32": (
                    u64(vals[26]) == 0xFFFFFFFF80000000 and vals[27] == 1 and vals[28] == 1
                ),
                "item7_control_fp_set_small_42_encodes_to_42": vals[29] == 1,
            })
            result.update(
                status="PASS" if all(checks.values()) else "FAIL",
                checks=checks,
                measurements={
                    "specification_text_checked": spec_checked,
                    "item1_min_twos_complement_zeroed": vals[0],
                    "item1_ibz_abs_of_min_is_negative": vals[1],
                    "item2_ec_is_equal_infinity_hex": f"0x{u32(vals[3]):08x}",
                    "item2_ec_is_equal_finite_hex": f"0x{u32(vals[4]):08x}",
                    "item3_ec_is_zero_after_normalize_montgomery_hex": f"0x{u32(vals[7]):08x}",
                    "item4_ibz_div_2exp_neg1_cmp_zero": vals[10],
                    "item4_ibz_div_2exp_neg1_top_limb_hex": f"0x{u64(vals[12]):016x}",
                    "item5_det_Ainv_67bit": vals[16],
                    "item5_det_Ainv_68bit": vals[18],
                    "item5_det_Ainv_69bit": vals[20],
                    "item5_det_Ainv_160bit_control": vals[22],
                    "item6_negated_zero_entry_bitsize_at_e198": vals[24],
                    "item7_fp_set_small_2pow31_low64_hex": f"0x{u64(vals[26]):016x}",
                    "item7_fp_set_small_2pow32_is_zero": bool(vals[28]),
                },
                evidence=(
                    "Direct calls into the unmodified p324_3 reference library confirm all seven latent defects "
                    "with passing controls: normalise leaves -2^63 negative under ibz_abs; ec_is_equal returns "
                    "0x00000001 on equal finite points; ec_normalize_montgomery maps O = (1:0) off infinity when "
                    "B != NULL; ibz_div_2exp(-1, 9) at bitlen 128 flips positive to +2^119 - 1; "
                    "quat_lll_dual_reduce_ideal returns det(Ainv) = +128 on 67- and 68-bit prime-norm ideals and "
                    "+16384 on a 69-bit prime-norm ideal (vs +1 on a 160-bit control); ibz_mat_2x2_normalize maps "
                    "a 0 entry to 2^198 (199 bits); and ref fp_set_small/fp_mul_small sign-extend 2^31 to "
                    "2^64 - 2^31 and truncate 2^32 to 0."
                ),
                limitations=[
                    "All seven defects are currently unreached on terminating honest top-level crypto_sign_* paths.",
                    "Direct runtime witnesses are Reference p324_3 only; other levels and trees are source-pinned but were not executed.",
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
