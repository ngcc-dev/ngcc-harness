#!/usr/bin/env python3
"""Check SQIsign-23: audit of hexagon:2612.05516v1 against SQIsign Round 3.

Verifies:
1. Pinned SQIsign-spec.pdf (§8.2.1 quantum baseline) and NIST call PDF hashes + anchors.
2. All three SQIsign Round 3 C trees (Reference_Implementation, broadwell, arm64)
   define the exact primes p324_3, p500_27, p664_17 and satisfy Theorem D's arithmetic
   conditions (p = c0 * 2^f - 1 prime, p == 7 mod 8 so D = 1, quadratic residue mod 7/7/3).
3. Section 15.1-15.2 Equation (15.1) recomputation of Table 4's nine G_it entries,
   Table 5's four dominant Step-2 rows, and first-run list widths 200 * b_p * y_1,
   together with a partial recomputation of Table 5's expected totals (importing the
   five non-dominant rows and inverse success factor from Table 5) and sensitivity
   checks (restored 2^35 Sobolev factor, Theorem 31.6 modified filter, +5 exponent
   uncertainty, MAXDEPTH = 2^64 DW-cost reversal at Cat 1 using paper-supplied
   Section 15.2 widths, and 2D-mesh sqrt(W) routing remaining asymptotically
   subexponential at L_p[1/2, sqrt(2/3)]).
4. Example-based pure-Python quaternion-lattice algebraic consistency check for
   Theorem F's classical Section 8 core: dimension-8 Lemma 8.3/8.4 skew-matrix
   identities (p in {23, 47, 71}) and Proposition 8.5's (2*D)^(-1) dual-lattice
   inclusion in a g=2, D=1 quaternion-lattice model at five small primes
   (p in {11, 19, 23, 47, 71}; without constructing the polarized geometric quotient)
   versus flipped dJ_U = -dJ_0 and non-scalar signature-(1,1) E_0^2 controls.
5. Registered security/sources.json metadata for hexagon:2612.05516v1 (offline by default;
   pass --paper-pdf PATH to also SHA-256-pin and pdftotext-check the external 157-page PDF).

Exit status:
  0  PASS
  1  FAIL
 77  SKIP (missing pdftotext or unfetched SQIsign specification/submission sources)
"""

from __future__ import annotations

import argparse
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path
import re
import shutil
import subprocess
import sys


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

SPEC_SHA256 = "843912e5eb3dee20288af9fc9f01c0e1f1055834d3ce87c4687795c13adfd73c"
NIST_CALL_SHA256 = "d66c2427fee94568791c1626c38c0c8dcd1825c4991482a0225599efc9b3ad5b"
HEXAGON_PDF_SHA256 = "4ae38b4a803ad335e2f7d753da94dae0bc70016abf5356bb7f50f14f68de52e9"

TOFFOLI_GATES = 22.0

TREES = (
    "Reference_Implementation",
    "Additional_Implementations/broadwell",
    "Additional_Implementations/arm64",
)

PRIME_META = {
    "p324_3": {
        "category": 1,
        "c0": 3,
        "f": 324,
        "bits": 326,
        "expected_d_prime": 7,
        "quat_data_sha256": "32a50eabadb828f1ba18d01b3f0875830e24466dc98ea1caedbc92d3084bd1b6",
        "ec_params_sha256": "851c7148cc1c106c922e961ca21ff9777129330b8889a17b9779edf23d4caf61",
    },
    "p500_27": {
        "category": 3,
        "c0": 27,
        "f": 500,
        "bits": 505,
        "expected_d_prime": 7,
        "quat_data_sha256": "82974b1037a27fb0bfb27002b4ff3b58e2979c49a4bba46a69c6f98574a0185b",
        "ec_params_sha256": "db5d1e13de4ea535b7421e3d48b1967cd600dc6f854bf35ace2aaff8aed1905a",
    },
    "p664_17": {
        "category": 5,
        "c0": 17,
        "f": 664,
        "bits": 669,
        "expected_d_prime": 3,
        "quat_data_sha256": "06ed806844f6eb53308cc8be2c0870b2264decb8faf36fbfa5a398cc85a8090e",
        "ec_params_sha256": "33cf69a3623d093e2de2e3ba9ebfce30a0d1bcdcf53e1025c238896d91d11ef7",
    },
}

# Table 4 parameters (hexagon:2612.05516v1 p. 65); all values are base-2 logs except j1 and k.
TABLE4 = {
    "p324_3": [
        {"bN": 60, "by": 19.5, "by1": 25.5, "j1": 5.5, "bI": 16.5, "mu_inv": 72.5, "k": 2150, "omega": 0.45, "Git_paper": 34.1, "mup_inv": 62.3},
        {"bN": 160, "by": 17.8, "by1": 24.0, "j1": 8.0, "bI": 13.5, "mu_inv": 67.7, "k": 1980, "omega": 0.55, "Git_paper": 34.1, "mup_inv": 36.7},
        {"bN": 322, "by": 16.6, "by1": 22.0, "j1": 11.0, "bI": 0.0, "mu_inv": 63.5, "k": 1800, "omega": 1.0, "Git_paper": 34.5, "mup_inv": 10.0},
    ],
    "p500_27": [
        {"bN": 79, "by": 25.4, "by1": 34.0, "j1": 5.5, "bI": 25.5, "mu_inv": 90.0, "k": 2600, "omega": 0.85, "Git_paper": 35.1, "mup_inv": 79.3},
        {"bN": 224, "by": 23.4, "by1": 31.5, "j1": 9.0, "bI": 21.0, "mu_inv": 85.8, "k": 2450, "omega": 1.0, "Git_paper": 35.3, "mup_inv": 50.0},
        {"bN": 490, "by": 22.0, "by1": 30.5, "j1": 14.0, "bI": 0.0, "mu_inv": 81.4, "k": 2240, "omega": 1.8, "Git_paper": 36.1, "mup_inv": 10.0},
    ],
    "p664_17": [
        {"bN": 92, "by": 30.1, "by1": 40.5, "j1": 5.5, "bI": 31.5, "mu_inv": 104.3, "k": 3000, "omega": 1.35, "Git_paper": 36.1, "mup_inv": 93.9},
        {"bN": 286, "by": 28.0, "by1": 38.5, "j1": 10.0, "bI": 27.0, "mu_inv": 99.6, "k": 2850, "omega": 1.65, "Git_paper": 36.4, "mup_inv": 58.7},
        {"bN": 646, "by": 26.4, "by1": 37.0, "j1": 15.0, "bI": 0.0, "mu_inv": 95.0, "k": 2640, "omega": 2.7, "Git_paper": 37.5, "mup_inv": 10.0},
    ],
}

# Table 5 & Section 15.2 published benchmarks (hexagon:2612.05516v1 pp. 1, 66).
TABLE5 = {
    "p324_3": {
        "iter": 70.9, "K": 70.6, "lists": 71.0, "searches": 66.7,
        "other": (66.6, 67.8, 65.6, 67.3, 68.7), "inv_p": 0.65, "total": 73.3,
        "qubits": 41.5, "top3_pct": 84, "bjs14": 116,
        "aes_unbounded": 83.4, "aes_md96": 83.0, "nist_md64_gates": 93.0,
        "attack_md64_gates": 74.0, "attack_md64_qubits": 42.0,
        "aes_md64_dw": 97.0, "attack_md64_dw": 106.0,
    },
    "p500_27": {
        "iter": 80.8, "K": 81.0, "lists": 81.2, "searches": 77.2,
        "other": (68.8, 71.0, 67.1, 69.5, 72.2), "inv_p": 0.5, "total": 83.1,
        "qubits": 50.6, "top3_pct": 98, "bjs14": 163,
        "aes_unbounded": 115.6, "aes_md96": 126.0, "nist_md64_gates": 157.0,
        "attack_md64_gates": 91.0, "attack_md64_qubits": 58.0,
        "aes_md64_dw": 161.0, "attack_md64_dw": 122.0,
    },
    "p664_17": {
        "iter": 88.9, "K": 89.1, "lists": 89.0, "searches": 84.2,
        "other": (72.3, 78.9, 68.8, 71.1, 73.7), "inv_p": 0.5, "total": 91.1,
        "qubits": 57.5, "top3_pct": 99, "bjs14": 205,
        "aes_unbounded": 148.0, "aes_md96": 190.0, "nist_md64_gates": 221.0,
        "attack_md64_gates": 108.0, "attack_md64_qubits": 74.0,
        "aes_md64_dw": 225.0, "attack_md64_dw": 138.0,
    },
}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)
    for sp in small_primes:
        if n == sp:
            return True
        if n % sp == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61):
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def parse_quatalg_prime(quat_data_path: Path) -> int:
    text = quat_data_path.read_text(encoding="utf-8")
    m = re.search(
        r"const\s+quat_alg_t\s+QUATALG_PINFTY\s*=\s*\{(.*?)\};",
        text,
        re.DOTALL,
    )
    if not m:
        raise ValueError(f"QUATALG_PINFTY not found in {quat_data_path}")
    block = m.group(1)
    m64 = re.search(r"#elif\s+RADIX\s*==\s*64.*?\.limbs\s*=\s*\{([^}]+)\}", block, re.DOTALL)
    if not m64:
        raise ValueError(f"RADIX == 64 limbs not found in {quat_data_path}")
    limbs = [int(tok.strip(), 16) for tok in m64.group(1).split(",") if tok.strip()]
    val = 0
    for idx, limb in enumerate(limbs):
        val |= limb << (64 * idx)
    return val


def parse_torsion_power(ec_params_path: Path) -> int:
    text = ec_params_path.read_text(encoding="utf-8")
    m = re.search(r"#define\s+TORSION_EVEN_POWER\s+(\d+)", text)
    if not m:
        raise ValueError(f"TORSION_EVEN_POWER not found in {ec_params_path}")
    return int(m.group(1))


# --- Section 15.1-15.2 formulas (hexagon:2612.05516v1 pp. 64-66) ---

def c_R(bp: int, by: float) -> float:
    return (2.0 * bp + by) * (by + 1.0) * (250.0 + 4.0 * by) + 9.0 * (bp ** 2)


def G_list(bp: int, by: float) -> float:
    prods = 27.0 * (by ** 2) + 270.0 * by + 30.0 * bp + 1300.0
    return TOFFOLI_GATES * prods * c_R(bp, by) * (2.0 ** by)


def G_K(bp: int, by: float) -> float:
    y = 2.0 ** by
    uses = 5.7 * (math.pi / 2.0) * math.sqrt(y)
    prods_per_use = 2.0 * (by ** 2) + 35.0 * by + 0.6 * bp + 270.0
    return TOFFOLI_GATES * uses * prods_per_use * c_R(bp, by) * y + 19.0 * G_list(bp, by)


def G_it(bp: int, bN: float, k: int, log2_inv_mu: float, log2_omega: float, extra_rstar_bits: float = 0.0) -> float:
    log2_rstar = 98.0 + extra_rstar_bits + 2.0 * log2_inv_mu
    b_upsilon = 23.0 + 0.5 * log2_inv_mu
    per_T = 300.0 * log2_rstar + 100.0 * bp + 95.0 * bN + 5.0 * (b_upsilon ** 2) + 9000.0
    return TOFFOLI_GATES * (2.0 * k * per_T + 120.0 * (bp ** 2)) * (2.0 ** log2_omega)


def G_int(bp: int, bN: float) -> float:
    fp2_prods = 512.0 * (227.0 * bN * math.log2(bN) + 260.0 * bN + 15400.0)
    return TOFFOLI_GATES * fp2_prods * 3.0 * (bp ** 2)


def lp_half_log2(p: int, c: float) -> float:
    ln_p = math.log(p)
    return (c * math.sqrt(ln_p * math.log(ln_p))) / math.log(2.0)


# --- Exact quaternion algebra for Theorem F (Section 8.2-8.3) ---

def qmul(x: tuple, y: tuple, p: int) -> tuple:
    a1, b1, c1, d1 = x
    a2, b2, c2, d2 = y
    return (
        a1 * a2 - b1 * b2 - p * c1 * c2 - p * d1 * d2,
        a1 * b2 + b1 * a2 + p * c1 * d2 - p * d1 * c2,
        a1 * c2 - b1 * d2 + c1 * a2 + d1 * b2,
        a1 * d2 + b1 * c2 - c1 * b2 + d1 * a2,
    )


def qadd(x: tuple, y: tuple) -> tuple:
    return tuple(u + v for u, v in zip(x, y))


def qscale(s: int, x: tuple) -> tuple:
    return tuple(s * u for u in x)


def qconj(x: tuple) -> tuple:
    return (x[0], -x[1], -x[2], -x[3])


def qnorm(x: tuple, p: int) -> int:
    return x[0] ** 2 + x[1] ** 2 + p * (x[2] ** 2 + x[3] ** 2)


def qip(x: tuple, y: tuple, p: int) -> Fraction:
    return 2 * (x[0] * y[0] + x[1] * y[1] + p * x[2] * y[2] + p * x[3] * y[3])


def lip_mat(y: tuple[int, int, int, int]) -> list[list[int]]:
    y0, y1, y2, y3 = y
    return [
        [y0, -y1, -y2, -y3],
        [y1, y0, -y3, y2],
        [y2, y3, y0, -y1],
        [y3, -y2, y1, y0],
    ]


def mat_T(M: list[list[int]]) -> list[list[int]]:
    return [[M[j][i] for j in range(len(M))] for i in range(len(M[0]))]


def make_J8(nu: tuple[int, int, int, int], alpha: list[list[int]]) -> list[list[tuple[int, int, int, int]]]:
    Fr = (0, 0, 1, 0)
    Ver = (0, 0, -1, 0)
    neg_nu_p = (-nu[0], nu[1], -nu[2], nu[3])  # -j * nu * j^{-1}
    alpha_T = mat_T(alpha)
    M = [[(0, 0, 0, 0) for _ in range(8)] for _ in range(8)]
    for r in range(4):
        M[r][r] = nu
        M[4 + r][4 + r] = neg_nu_p
        for c in range(4):
            M[r][4 + c] = qscale(-alpha_T[r][c], Ver)
            M[4 + r][c] = qscale(alpha[r][c], Fr)
    return M


def qmat_mul(A: list[list[tuple]], B: list[list[tuple]], p: int) -> list[list[tuple]]:
    n = len(A)
    C = [[(0, 0, 0, 0) for _ in range(n)] for _ in range(n)]
    for i in range(n):
        for k in range(n):
            if A[i][k] == (0, 0, 0, 0):
                continue
            for j in range(n):
                if B[k][j] == (0, 0, 0, 0):
                    continue
                C[i][j] = qadd(C[i][j], qmul(A[i][k], B[k][j], p))
    return C


def qmat_dag(A: list[list[tuple]]) -> list[list[tuple]]:
    n = len(A)
    return [[qconj(A[j][i]) for j in range(n)] for i in range(n)]


def egcd(a: int, b: int) -> tuple[int, int, int]:
    if b == 0:
        return (a, 1, 0)
    g, x, y = egcd(b, a % b)
    return (g, y, x - (a // b) * y)


def det_exact(M: list[list[Fraction]]) -> Fraction:
    n = len(M)
    A = [[Fraction(x) for x in row] for row in M]
    det = Fraction(1)
    for col in range(n):
        piv = next((r for r in range(col, n) if A[r][col] != 0), None)
        if piv is None:
            return Fraction(0)
        if piv != col:
            A[col], A[piv] = A[piv], A[col]
            det = -det
        det *= A[col][col]
        for r in range(col + 1, n):
            fac = A[r][col] / A[col][col]
            if fac != 0:
                for c in range(col, n):
                    A[r][c] -= fac * A[col][c]
    return det


def verify_lemma_8_3_8_4_dim8(primes: tuple[int, ...] = (23, 47, 71)) -> list[dict]:
    records = []
    for p in primes:
        D = 1
        nu = (0, 2, 1, 2)  # skew element in O_0 with deg(nu) = 4 + 5p, p not dividing deg(nu)
        n = qnorm(nu, p)
        assert n % p != 0
        N = 5 * 7 * 13  # 455
        b = None
        while b is None:
            for cand in range(2, 2 * p, 2):
                if (n * cand * cand - D * N * N) % p == 0 and D * N * N > n * cand * cand:
                    b = cand
                    break
            if b is None:
                N *= 11
        m = (D * N * N - n * b * b) // p
        assert m > 0 and m % 4 != 0
        y = None
        for y0 in range(1, math.isqrt(m) + 1):
            rem1 = m - y0 * y0
            for y1 in range(0, math.isqrt(rem1) + 1):
                rem2 = rem1 - y1 * y1
                for y2 in range(0, math.isqrt(rem2) + 1):
                    rem3 = rem2 - y2 * y2
                    y3 = math.isqrt(rem3)
                    if y3 * y3 == rem3 and math.gcd(math.gcd(y0, y1), math.gcd(y2, y3)) == 1:
                        y = (y0, y1, y2, y3)
                        break
                if y:
                    break
            if y:
                break
        assert y is not None
        g01, u0, u1 = egcd(y[0], y[1])
        g23, u2, u3 = egcd(y[2], y[3])
        g, w0, w1 = egcd(g01, g23)
        assert g == 1
        yp = (w0 * u0, w0 * u1, w1 * u2, w1 * u3)
        assert sum(a * c for a, c in zip(y, yp)) == 1

        J = make_J8(qscale(b, nu), lip_mat(y))
        Jp = make_J8((0, 0, 0, 0), lip_mat(yp))
        skew_ok = (
            qmat_dag(J) == [[qscale(-1, J[r][c]) for c in range(8)] for r in range(8)]
            and qmat_dag(Jp) == [[qscale(-1, Jp[r][c]) for c in range(8)] for r in range(8)]
        )
        J2 = qmat_mul(J, J, p)
        j2_ok = all(
            J2[r][c] == ((-D * N * N, 0, 0, 0) if r == c else (0, 0, 0, 0))
            for r in range(8) for c in range(8)
        )
        JJp = qmat_mul(J, Jp, p)
        JpJ = qmat_mul(Jp, J, p)
        anticomm_ok = all(
            qadd(JJp[r][c], JpJ[r][c]) == ((-2 * p, 0, 0, 0) if r == c else (0, 0, 0, 0))
            for r in range(8) for c in range(8)
        )
        entry11_ok = Jp[0][0] == (0, 0, 0, 0) and JpJ[0][0] == (-p, 0, 0, 0)
        # Tangent map d(Fr) = d(Ver) = 0; diagonal entries all share (0, 2*b mod p).
        d_diag = [(J[r][r][0] % p, J[r][r][1] % p) for r in range(8)]
        scalar_dJ_ok = len(set(d_diag)) == 1 and d_diag[0] == (0, (2 * b) % p) and d_diag[0][1] != 0
        records.append({
            "p": p,
            "N": N,
            "b": b,
            "y": list(y),
            "y_prime": list(yp),
            "skew_ok": skew_ok,
            "J2_eq_neg_DN2": j2_ok,
            "JJp_plus_JpJ_eq_neg_2p": anticomm_ok,
            "entry11_ok": entry11_ok,
            "scalar_tangent_ok": scalar_dJ_ok,
        })
    return records


def verify_prop_8_5_cancellation(primes: tuple[int, ...] = (11, 19, 23, 47, 71)) -> list[dict]:
    B = (
        (Fraction(1), Fraction(0), Fraction(0), Fraction(0)),
        (Fraction(0), Fraction(1), Fraction(0), Fraction(0)),
        (Fraction(0), Fraction(1, 2), Fraction(1, 2), Fraction(0)),
        (Fraction(1, 2), Fraction(0), Fraction(0), Fraction(1, 2)),
    )

    def to_O0(q: tuple[Fraction, Fraction, Fraction, Fraction]) -> list[int]:
        a, b, c, d = q
        res = (a - d, b - c, 2 * c, 2 * d)
        assert all(x.denominator == 1 for x in res)
        return [int(x) for x in res]

    def find_g2_witness(p: int) -> tuple[tuple[int, int, int, int], int, int, int]:
        for a_i in (1, 2, 3, 4):
            for c, d in ((1, 0), (1, 1), (2, 0), (2, 1)):
                s0 = c * c + d * d
                for N in range(3, 500, 2):
                    if math.gcd(N, p) != 1:
                        continue
                    for b in range(1, 30):
                        rem = N * N - (a_i * a_i + s0 * p) * b * b
                        if rem > 0 and rem % p == 0:
                            y0_sq = rem // p
                            y0 = math.isqrt(y0_sq)
                            if (
                                y0 > 0
                                and y0 * y0 == y0_sq
                                and math.gcd(b, N) == 1
                                and math.gcd(y0, N) == 1
                            ):
                                return (0, a_i, c, d), N, b, y0
        raise RuntimeError(f"no g=2 descent witness found for p={p}")

    def inv_exact(M: list[list[Fraction]]) -> list[list[Fraction]]:
        n = len(M)
        aug = [
            [Fraction(M[r][c]) for c in range(n)]
            + [Fraction(1 if r == c else 0) for c in range(n)]
            for r in range(n)
        ]
        for col in range(n):
            piv = next((r for r in range(col, n) if aug[r][col] != 0), None)
            if piv is None:
                raise ValueError("singular Gram matrix")
            aug[col], aug[piv] = aug[piv], aug[col]
            pv = aug[col][col]
            aug[col] = [x / pv for x in aug[col]]
            for r in range(n):
                if r != col and aug[r][col] != 0:
                    f = aug[r][col]
                    aug[r] = [aug[r][c] - f * aug[col][c] for c in range(2 * n)]
        return [row[n:] for row in aug]

    def z_kernel_basis(A_int: list[list[int]]) -> list[list[int]]:
        """Exact Z-basis of ker_Z(A_int) for an 8x8 integer matrix via unimodular column HNF."""
        m = len(A_int)
        n = len(A_int[0])
        M = [row[:] for row in A_int]
        U = [[1 if i == j else 0 for j in range(n)] for i in range(n)]

        def swap_cols(c1: int, c2: int) -> None:
            if c1 == c2:
                return
            for r in range(m):
                M[r][c1], M[r][c2] = M[r][c2], M[r][c1]
            for r in range(n):
                U[r][c1], U[r][c2] = U[r][c2], U[r][c1]

        def add_col(dst: int, src: int, q: int) -> None:
            if q == 0:
                return
            for r in range(m):
                M[r][dst] += q * M[r][src]
            for r in range(n):
                U[r][dst] += q * U[r][src]

        def neg_col(c: int) -> None:
            for r in range(m):
                M[r][c] = -M[r][c]
            for r in range(n):
                U[r][c] = -U[r][c]

        piv_col = 0
        for row in range(m):
            while True:
                nz = [c for c in range(piv_col, n) if M[row][c] != 0]
                if not nz:
                    break
                best = min(nz, key=lambda c: abs(M[row][c]))
                swap_cols(piv_col, best)
                if M[row][piv_col] < 0:
                    neg_col(piv_col)
                changed = False
                for c in range(piv_col + 1, n):
                    if M[row][c] != 0:
                        q = -(M[row][c] // M[row][piv_col])
                        add_col(c, piv_col, q)
                        if M[row][c] != 0:
                            changed = True
                if not changed:
                    piv_col += 1
                    break
        # Columns piv_col..n-1 of U form an exact Z-basis of ker_Z(A_int)!
        basis = [[U[r][c] for r in range(n)] for c in range(piv_col, n)]
        for vec in basis:
            for r in range(m):
                assert sum(A_int[r][c] * vec[c] for c in range(n)) == 0
        return basis

    def descended_lattice_stats(
        p: int, nu: tuple[int, int, int, int], N: int, b: int, y0: int, flip: bool
    ) -> tuple[int, bool]:
        sign = 1 if (b * nu[1] - N) % p == 0 else -1
        assert (b * nu[1] - sign * N) % p == 0
        if flip:
            sign = -sign
        J0 = (0, sign, 0, 0)
        Fr = (0, 0, 1, 0)
        Ver = (0, 0, -1, 0)
        bnu = tuple(b * x for x in nu)
        neg_bnup = (-bnu[0], bnu[1], -bnu[2], bnu[3])
        Jmat = [
            [bnu, tuple(-y0 * x for x in Ver)],
            [tuple(y0 * x for x in Fr), neg_bnup],
        ]
        cols = []
        for slot in range(2):
            for bi in range(4):
                w = [(Fraction(0),) * 4, (Fraction(0),) * 4]
                w[slot] = B[bi]
                Jw = [
                    tuple(
                        u + v
                        for u, v in zip(qmul(Jmat[r][0], w[0], p), qmul(Jmat[r][1], w[1], p))
                    )
                    for r in range(2)
                ]
                NwJ0 = [tuple(N * x for x in qmul(w[r], J0, p)) for r in range(2)]
                diff = [tuple(Jw[r][k] - NwJ0[r][k] for k in range(4)) for r in range(2)]
                cols.append(to_O0(diff[0]) + to_O0(diff[1]))
        A_int = [[cols[c][r] for c in range(8)] for r in range(8)]
        z_basis = z_kernel_basis(A_int)
        assert len(z_basis) == 4
        qs = []
        for vec in z_basis:
            q0 = tuple(sum(vec[k] * B[k][j] for k in range(4)) for j in range(4))
            q1 = tuple(sum(vec[4 + k] * B[k][j] for k in range(4)) for j in range(4))
            qs.append((q0, q1))
        G_mat = [
            [(qip(qs[i][0], qs[j][0], p) + qip(qs[i][1], qs[j][1], p)) / N for j in range(4)]
            for i in range(4)
        ]
        assert all(x.denominator == 1 for row in G_mat for x in row)
        det_val = det_exact(G_mat)
        assert det_val.denominator == 1
        # Proposition 8.5 dual-lattice inclusion (D = 1): (M^+)^# <= (2*D)^(-1) M^+ iff 2 * G^(-1) is integral.
        G_inv = inv_exact(G_mat)
        dual_in_half_M = all((2 * x).denominator == 1 for row in G_inv for x in row)
        return int(det_val), dual_in_half_M

    records = []
    for p in primes:
        G_O0 = [[qip(u, v, p) for v in B] for u in B]
        det_O0 = int(det_exact(G_O0))
        G_nonscalar = [[2 * x for x in row] for row in G_O0]
        det_nonscalar_e02 = int(det_exact(G_nonscalar))
        nonscalar_dual_in_half = all(
            (2 * x).denominator == 1 for row in inv_exact(G_nonscalar) for x in row
        )
        nu, N, b, y0 = find_g2_witness(p)
        det_matched, matched_dual_ok = descended_lattice_stats(p, nu, N, b, y0, flip=False)
        det_flipped, flipped_dual_ok = descended_lattice_stats(p, nu, N, b, y0, flip=True)
        records.append({
            "p": p,
            "nu": list(nu),
            "N": N,
            "b": b,
            "y0": y0,
            "det_O0": det_O0,
            "det_nonscalar_E0_sq": det_nonscalar_e02,
            "expected_nonscalar_16_p2": 16 * (p ** 2),
            "nonscalar_dual_in_2D_inv_M": nonscalar_dual_in_half,
            "det_model_matched_dJ": det_matched,
            "matched_dual_in_2D_inv_M": matched_dual_ok,
            "det_model_flipped_dJ": det_flipped,
            "expected_flipped_16_p4": 16 * (p ** 4),
            "flipped_dual_in_2D_inv_M": flipped_dual_ok,
            "ok": (
                det_O0 == p * p
                and det_nonscalar_e02 == 16 * (p ** 2)
                and (not nonscalar_dual_in_half)
                and det_matched == 16
                and matched_dual_ok
                and det_flipped == 16 * (p ** 4)
                and (not flipped_dual_ok)
            ),
        })
    return records


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Optional JSON report output path.")
    parser.add_argument(
        "--paper-pdf",
        type=Path,
        help="Optional local copy of hexagon:2612.05516v1 PDF to SHA-256 and pdftotext verify.",
    )
    args = parser.parse_args()

    pdftotext = shutil.which("pdftotext")
    if not pdftotext:
        print("SKIP: pdftotext is required", file=sys.stderr)
        return 77

    spec_path = HERE / "SQIsign-spec.pdf"
    nist_call_path = ROOT / "doc/NIST-call-for-proposals.pdf"
    sub_root = HERE / "submission/SQIsign"
    if not spec_path.is_file() or not sub_root.is_dir():
        print("SKIP: SQIsign specification or submission tree not present", file=sys.stderr)
        return 77

    # 1. Spec & NIST call PDFs + §8.2.1 quantum baseline anchors
    spec_sha = sha256_file(spec_path)
    nist_call_sha = sha256_file(nist_call_path) if nist_call_path.is_file() else None
    spec_sec82 = subprocess.check_output(
        [pdftotext, "-f", "106", "-l", "110", str(spec_path), "-"],
        text=True,
    )
    spec_norm = " ".join(spec_sec82.split())
    spec_anchors = {
        "has_prime_bit_logs": "325, 504, 668" in spec_norm,
        "has_bjs14_p14": "Biasse, Jao, and Sankar" in spec_norm and "p1/4" in spec_norm,
        "has_tani_claw_exponents": "72.2, 112, and 148.4" in spec_norm,
        "has_remark_8_2_2": "Remark 8.2.2" in spec_norm,
    }

    # 2. Pin and parse all 3 C trees x 3 levels for exact primes & Theorem D conditions
    prime_checks = {}
    all_prime_files_ok = True
    all_thm_d_ok = True
    for name, meta in PRIME_META.items():
        expected_p = meta["c0"] * (1 << meta["f"]) - 1
        tree_results = {}
        for tree in TREES:
            qpath = sub_root / tree / "src/precomp/ref" / name / "quaternion_data.c"
            epath = sub_root / tree / "src/precomp/ref" / name / "include/ec_params.h"
            if not qpath.is_file() or not epath.is_file():
                print(f"SKIP: missing {qpath} or {epath}", file=sys.stderr)
                return 77
            qsha = sha256_file(qpath)
            esha = sha256_file(epath)
            parsed_p = parse_quatalg_prime(qpath)
            parsed_f = parse_torsion_power(epath)
            ok = (
                qsha == meta["quat_data_sha256"]
                and esha == meta["ec_params_sha256"]
                and parsed_p == expected_p
                and parsed_f == meta["f"]
            )
            all_prime_files_ok = all_prime_files_ok and ok
            tree_results[tree] = ok

        p_is_prime = is_probable_prime(expected_p)
        mod8 = expected_p % 8
        mod3 = expected_p % 3
        mod7 = expected_p % 7
        qr_mod3 = mod3 == 1
        qr_mod7 = mod7 in (1, 2, 4)
        thm_d_ok = (
            p_is_prime
            and expected_p.bit_length() == meta["bits"]
            and (meta["c0"] % 2 == 1)
            and mod8 == 7  # p == 3 (mod 4) => D = 1 (j(E_0) = 1728)
            and ((meta["expected_d_prime"] == 3 and qr_mod3) or (meta["expected_d_prime"] == 7 and qr_mod7))
        )
        all_thm_d_ok = all_thm_d_ok and thm_d_ok
        prime_checks[name] = {
            "category": meta["category"],
            "c0": meta["c0"],
            "f": meta["f"],
            "bit_length": expected_p.bit_length(),
            "is_probable_prime": p_is_prime,
            "p_mod_8": mod8,
            "p_mod_3": mod3,
            "p_mod_7": mod7,
            "theorem_d_D_prime": meta["expected_d_prime"],
            "theorem_d_conditions_hold": thm_d_ok,
            "three_tree_pins_ok": all(tree_results.values()),
            "tree_results": tree_results,
        }

    # 3. Recompute Estimate B from Section 15.1-15.2 / Eq. (15.1) & Table 4 -> compare Table 5
    estimate_rows = {}
    eq15_1_all_match = True
    sobolev_delta_small = True
    dw_md64_cat1_reversal = True
    mesh_2d_check_ok = True
    asymptotic_2d_exp = math.sqrt(3.0 / 8.0) + 1.0 / (2.0 * math.sqrt(6.0))
    asymptotic_2d_exact = math.sqrt(2.0 / 3.0)

    for name, meta in PRIME_META.items():
        bp = meta["bits"]
        p = meta["c0"] * (1 << meta["f"]) - 1
        runs = TABLE4[name]
        p5 = TABLE5[name]

        tot_iter = 0.0
        tot_iter_sobolev = 0.0
        tot_K = 0.0
        tot_lists = 0.0
        tot_search = 0.0
        git_checks = []
        for run in runs:
            git = G_it(bp, run["bN"], run["k"], run["mu_inv"], run["omega"])
            git_sob = G_it(bp, run["bN"], run["k"], run["mu_inv"], run["omega"], extra_rstar_bits=35.0)
            git_log2 = math.log2(git)
            git_ok = abs(git_log2 - run["Git_paper"]) <= 0.06
            eq15_1_all_match = eq15_1_all_match and git_ok
            git_checks.append({"calc": round(git_log2, 3), "paper": run["Git_paper"], "ok": git_ok})
            amp_factor = 1.5 * (math.pi / 4.0) * (2.0 ** (run["mu_inv"] / 2.0) + 2.0 ** (run["mup_inv"] / 2.0))
            tot_iter += amp_factor * git
            tot_iter_sobolev += amp_factor * git_sob
            tot_K += G_K(bp, run["by"]) + G_K(bp, run["by"] - 2.0)
            tot_lists += run["j1"] * G_list(bp, run["by1"])
            if run["bI"] > 0:
                tot_search += 2.0 * (2.0 ** run["bI"]) * G_int(bp, run["bN"] + (2.0 / 3.0) * run["bI"])

        other_sum = sum(2.0 ** x for x in p5["other"])
        base_sum = tot_iter + tot_K + tot_lists + tot_search + other_sum
        sob_sum = tot_iter_sobolev + tot_K + tot_lists + tot_search + other_sum
        total_log2 = math.log2(base_sum) + p5["inv_p"]
        sob_total_log2 = math.log2(sob_sum) + p5["inv_p"]
        sobolev_delta = sob_total_log2 - total_log2
        sobolev_delta_small = sobolev_delta_small and (0.0 < sobolev_delta < 0.12)

        iter_l2 = math.log2(tot_iter)
        K_l2 = math.log2(tot_K)
        lists_l2 = math.log2(tot_lists)
        search_l2 = math.log2(tot_search)
        top3_share = (tot_iter + tot_K + tot_lists) / base_sum
        qubits_l2 = math.log2(200.0 * bp * (2.0 ** runs[0]["by1"]))
        toffoli_l2 = total_log2 - math.log2(TOFFOLI_GATES)

        row_matches = (
            abs(iter_l2 - p5["iter"]) <= 0.06
            and abs(K_l2 - p5["K"]) <= 0.06
            and abs(lists_l2 - p5["lists"]) <= 0.06
            and abs(search_l2 - p5["searches"]) <= 0.06
            and abs(total_log2 - p5["total"]) <= 0.06
            and abs(qubits_l2 - p5["qubits"]) <= 0.06
            and round(100.0 * top3_share) == p5["top3_pct"]
        )
        eq15_1_all_match = eq15_1_all_match and row_matches

        lp_gates = lp_half_log2(p, math.sqrt(3.0 / 8.0))
        lp_qubits = lp_half_log2(p, 1.0 / math.sqrt(6.0))
        mesh_2d_gates = total_log2 + 0.5 * qubits_l2
        full_dw_unbounded = total_log2 + qubits_l2

        md64_dw_calc = 64.0 + p5["attack_md64_qubits"]
        if meta["category"] == 1:
            dw_md64_cat1_reversal = dw_md64_cat1_reversal and (md64_dw_calc == p5["attack_md64_dw"] > p5["aes_md64_dw"])
            mesh_2d_check_ok = mesh_2d_check_ok and (mesh_2d_gates > p5["aes_unbounded"])
        else:
            dw_md64_cat1_reversal = dw_md64_cat1_reversal and (md64_dw_calc == p5["attack_md64_dw"] < p5["aes_md64_dw"])
            mesh_2d_check_ok = mesh_2d_check_ok and (mesh_2d_gates < p5["aes_unbounded"])

        estimate_rows[name] = {
            "bits_p": bp,
            "L_p_half_sqrt_3_8_log2": round(lp_gates, 3),
            "L_p_half_1_sqrt_6_log2": round(lp_qubits, 3),
            "concrete_gate_overhead_above_Lp": round(total_log2 - lp_gates, 3),
            "concrete_qubit_overhead_above_Lp": round(qubits_l2 - lp_qubits, 3),
            "table4_Git_checks": git_checks,
            "step2_iter_log2": round(iter_l2, 3),
            "step2_K_log2": round(K_l2, 3),
            "step2_lists_log2": round(lists_l2, 3),
            "step2_searches_log2": round(search_l2, 3),
            "step2_top3_share_pct": round(100.0 * top3_share, 2),
            "expected_total_gates_log2": round(total_log2, 3),
            "expected_total_toffoli_log2": round(toffoli_l2, 3),
            "qubits_200_bp_y1_log2": round(qubits_l2, 3),
            "sobolev_2_35_restored_delta_bits": round(sobolev_delta, 4),
            "thm31_6_plus_1_3_gates_log2": round(total_log2 + 1.3, 3),
            "upper_plus_5_gates_log2": round(total_log2 + 5.0, 3),
            "thm31_6_and_plus_5_gates_log2": round(total_log2 + 6.3, 3),
            "gap_vs_aes_unbounded_bits": round(total_log2 - p5["aes_unbounded"], 3),
            "gap_vs_aes_md96_bits": round(total_log2 - p5["aes_md96"], 3),
            "gap_vs_nist_md64_gates_bits": round(p5["attack_md64_gates"] - p5["nist_md64_gates"], 3),
            "md64_dw_cost_log2": md64_dw_calc,
            "gap_vs_aes_md64_dw_bits": round(md64_dw_calc - p5["aes_md64_dw"], 3),
            "mesh_2d_G_sqrt_W_log2": round(mesh_2d_gates, 3),
            "unbounded_G_times_W_log2": round(full_dw_unbounded, 3),
            "matches_table5": row_matches,
        }

    # 4. Exact quaternion algebra checks for Theorem F (Section 8)
    dim8_records = verify_lemma_8_3_8_4_dim8()
    prop85_records = verify_prop_8_5_cancellation()

    # 5. Registered sources.json metadata check (offline; optional --paper-pdf check)
    sources_path = ROOT / "security/sources.json"
    sources_list = json.loads(sources_path.read_text(encoding="utf-8")) if sources_path.is_file() else []
    by_id = {entry["id"]: entry for entry in sources_list}
    meta_entry = by_id.get("sqisign-hexagon-2612-05516")
    pdf_entry = by_id.get("sqisign-hexagon-2612-05516-pdf")
    sources_ok = (
        meta_entry is not None
        and meta_entry.get("url") == "https://hexagonmath.org/2612.05516v1"
        and "SQIsign" in meta_entry.get("schemes", [])
        and "no parts" in meta_entry.get("required_text", [])
        and pdf_entry is not None
        and pdf_entry.get("url") == "https://hexagonmath.org/pdf/2612.05516v1"
        and pdf_entry.get("expected_sha256") == HEXAGON_PDF_SHA256
    )

    paper_pdf_check = {"provided": False}
    paper_pdf_ok = True
    if args.paper_pdf is not None:
        if not args.paper_pdf.is_file():
            paper_pdf_ok = False
            paper_pdf_check = {"provided": True, "exists": False}
        else:
            got_sha = sha256_file(args.paper_pdf)
            pdf_txt = subprocess.check_output(
                [pdftotext, "-f", "1", "-l", "68", str(args.paper_pdf), "-"],
                text=True,
            )
            pdf_norm = " ".join(pdf_txt.split())
            anchors = {
                "estimate_b": "Estimate B." in pdf_norm,
                "theorem_f": "Theorem F." in pdf_norm,
                "table_6_circuit_unproved": "correctness of the circuit not proved" in pdf_norm,
                "table_6_filter_out_of_range": "first term of Theorem 28.12, outside its range" in pdf_norm,
                "no_smaller_depths": "does not treat smaller depths" in pdf_norm,
            }
            paper_pdf_ok = (got_sha == HEXAGON_PDF_SHA256) and all(anchors.values())
            paper_pdf_check = {
                "provided": True,
                "exists": True,
                "sha256_match": got_sha == HEXAGON_PDF_SHA256,
                "anchors": anchors,
            }

    checks = {
        "pinned_sqisign_spec_sha256": spec_sha == SPEC_SHA256,
        "pinned_nist_call_sha256": nist_call_sha == NIST_CALL_SHA256,
        "spec_section_8_2_1_quantum_anchors": all(spec_anchors.values()),
        "three_tree_sqisign_prime_pins_and_values": all_prime_files_ok,
        "theorem_d_prime_hypotheses_hold_for_all_three_sets": all_thm_d_ok,
        "estimate_b_eq15_1_step2_and_partial_totals_match_tables_4_and_5": eq15_1_all_match,
        "estimate_b_sobolev_2_35_sensitivity_below_0_12_bits": sobolev_delta_small,
        "maxdepth_2_64_dw_cost_reverses_cat1_and_stays_below_cat3_cat5_using_paper_widths": dw_md64_cat1_reversal,
        "mesh_2d_G_sqrt_W_reverses_cat1_and_remains_asymptotically_subexponential": (
            mesh_2d_check_ok and math.isclose(asymptotic_2d_exp, asymptotic_2d_exact, rel_tol=1e-12)
        ),
        "theorem_f_lemma_8_3_8_4_dim8_example_identities_exact": all(
            r["skew_ok"]
            and r["J2_eq_neg_DN2"]
            and r["JJp_plus_JpJ_eq_neg_2p"]
            and r["entry11_ok"]
            and r["scalar_tangent_ok"]
            for r in dim8_records
        ),
        "theorem_f_prop_8_5_quaternion_lattice_model_dual_inclusion_vs_controls": all(
            r["ok"] for r in prop85_records
        ),
        "sources_json_records_hexagon_2612_05516_metadata_and_pdf_sha256": sources_ok,
        "optional_paper_pdf_verification": paper_pdf_ok,
    }

    result = {
        "finding": "SQIsign-23",
        "evidence": (
            "audit of unreviewed AI-generated hexagon:2612.05516v1 against pinned SQIsign "
            "Round 3 parameters, Section 15.1-15.2 Equation (15.1) recomputation of Table 4 "
            "G_it and Table 5 Step-2 rows with partial total recomputation (importing five "
            "non-dominant Table 5 rows, success factor, and paper-supplied MAXDEPTH=2^64 "
            "widths), and example-based pure-Python quaternion-lattice algebraic consistency "
            "checks for Theorem F Section 8 at small primes (without constructing the "
            "polarized geometric quotient); not a verification of the 157-page quantum proof "
            "or an executed quantum attack"
        ),
        "spec_section_8_2_1_anchors": spec_anchors,
        "sqisign_primes": prime_checks,
        "estimate_b_audit": estimate_rows,
        "asymptotic_2d_mesh_constant": {
            "sqrt_3_8_plus_1_over_2sqrt_6": round(asymptotic_2d_exp, 6),
            "sqrt_2_3": round(asymptotic_2d_exact, 6),
        },
        "theorem_f_section_8_checks": {
            "lemma_8_3_8_4_dim8": dim8_records,
            "proposition_8_5_cancellation": prop85_records,
        },
        "paper_pdf_check": paper_pdf_check,
        "checks": checks,
        "status": "PASS" if all(checks.values()) else "FAIL",
    }

    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
