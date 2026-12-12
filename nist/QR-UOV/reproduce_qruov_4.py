#!/usr/bin/env python3
"""Reproduce QR-UOV-4's direct Hashimoto(k_H=0) -> PXL and Target Quotient ->
Hashimoto(k_H=0) -> PXL cost-model lead across all 15 On-Ramp Round 3 QR-UOV
parameter sets, plus a 20-seed deterministic structured quotient-ring
target-quotient toy verification with Algorithm 3 line 6 sign canonicalization.

Pure Python 3 standard library only; does not require QR-UOV/submission/.
"""

from __future__ import annotations

from functools import lru_cache
from math import comb, e, inf, log2
import random


# All 15 Round 3 QR-UOV parameter sets (6 main q=127 sets + 9 Appendix B sets).
ALL_SETS = (
    # name, q, n, m, target
    ("1q127L10", 127, 600, 60, 143),
    ("1q127L3", 127, 210, 54, 143),
    ("3q127L3", 127, 306, 78, 207),
    ("3q127L10", 127, 910, 90, 207),
    ("5q127L3", 127, 411, 105, 272),
    ("5q127L10", 127, 1150, 110, 272),
    ("1q31L3", 31, 225, 60, 143),
    ("1q31L10", 31, 670, 70, 143),
    ("1q7L10", 7, 840, 100, 143),
    ("3q31L3", 31, 333, 87, 207),
    ("3q31L10", 31, 990, 100, 207),
    ("3q7L10", 7, 1240, 140, 207),
    ("5q31L3", 31, 438, 114, 272),
    ("5q31L10", 31, 1240, 120, 272),
    ("5q7L10", 7, 1680, 190, 272),
)


def hilbert_coeff(nvars: int, equations: int, degree: int) -> int:
    """[z^degree] (1-z^2)^equations / (1-z)^nvars."""
    return sum(
        (-1) ** j
        * comb(equations, j)
        * comb(degree - 2 * j + nvars - 1, nvars - 1)
        for j in range(min(equations, degree // 2) + 1)
    )


@lru_cache(None)
def pxl(q: int, n: int, equations: int, omega: float) -> tuple[float, int, int, float]:
    """Return the best affine PXL gate estimate and its (k, D, log2_memory_elements)."""
    field_bits = log2(q)
    gate_factor = 2 * field_bits * field_bits + field_bits
    if n <= 1:
        return log2(gate_factor), 0, 2, 0.0
    best = (inf, 0, 0, 0.0)
    for k in range(1, n):
        # Specification equation (10) uses n-k+1 in the denominator.
        degree = next(
            d for d in range(400)
            if hilbert_coeff(n - k + 1, equations, d) <= 0
        )
        alpha = sum(
            max(hilbert_coeff(n - k, equations, d), 0)
            for d in range(degree + 1)
        )
        left = (
            k * k * alpha
            * comb(n - k + degree, degree)
            * comb(n + degree, degree)
        )
        right_log = k * field_bits + log2(
            alpha * alpha * comb(k + degree, degree) + alpha ** omega
        )
        left_log = log2(left)
        operation_log = max(left_log, right_log) + log2(
            1 + 2 ** -abs(left_log - right_log)
        )
        gate_log = operation_log + log2(gate_factor)
        memory_elements_log = log2(comb(k + degree, degree)) + 2 * log2(
            comb(n - k + degree, degree)
        )
        if gate_log < best[0]:
            best = (gate_log, k, degree, memory_elements_log)
        if k * field_bits > best[0] + 5:
            break
    return best


def hashimoto_admissible(n: int, m: int, b: int) -> bool:
    return (n - (m - b - 1) * (b + 2) > b + 1) and (n - m + 1 > b * (m - b))


def logsum(*values: float) -> float:
    top = max(values)
    return top + log2(sum(2 ** (v - top) for v in values))


def best_hashimoto_pxl(q: int, n: int, m: int, omega: float) -> dict:
    """Minimize full zero-guess Hashimoto(b) -> PXL cost over admissible b <= m // 2."""
    best = None
    for b in range(0, m // 2 + 1):
        if not hashimoto_admissible(n, m, b):
            continue
        res = m - b - 1
        g_res, k_opt, d_opt, mem_el = pxl(q, res, res, omega)
        c_cent = pxl(q, b + 1, b + 1, omega)[0] + log2(m - b)
        parts = (g_res, c_cent, pxl(q, b, b, omega)[0]) if b >= 1 else (g_res, c_cent)
        tot = logsum(*parts)
        cand = {
            "b": b,
            "residual": res,
            "res_gates": g_res,
            "full_gates": tot,
            "k": k_opt,
            "degree": d_opt,
            "mem_elements_log2": mem_el,
            "mem_bits_log2": mem_el + log2(log2(q)),
        }
        if best is None or tot < best["full_gates"]:
            best = cand
    assert best is not None
    return best


@lru_cache(None)
def d_xl(nvars: int, equations: int) -> int:
    for d in range(1, 3 * equations + 10):
        if hilbert_coeff(nvars + 1, equations, d) <= 0:
            return d
    raise RuntimeError


@lru_cache(None)
def mq_wxl(q: int, nvars: int, equations: int) -> float:
    if nvars <= 0 or equations <= 0:
        return 0.0
    r = log2(q)
    g_q = 2 * r * r + r
    return min(
        (q ** k) * 3 * comb(nvars - k + 2, 2) * (comb(nvars - k + d_xl(nvars - k, equations), d_xl(nvars - k, equations)) ** 2) * g_q
        for k in range(max(0, nvars - equations + 1), nvars + 1)
    )


def sakata_takagi_tq_wxl_1q127l10() -> tuple[float, int, int]:
    """Verify Sakata-Takagi (ePrint 2026/3056 Table 6) TQ + Hashimoto -> WXL on 1q127L10."""
    q, n, m = 127, 599, 59
    retry = -log2((q - 1) / (2 * q))
    best = (inf, 0, 0)
    for a in range(1, m):
        for c in range(0, m - a):
            if n < max((a + 1) * (m - c - a + 1), a * (m - c) - (a - 1) ** 2 + c):
                continue
            tot = (m - a - c + 1) * mq_wxl(q, a, a) + (q ** c) * (
                (mq_wxl(q, a - 1, a - 1) if a > 1 else 0.0) + mq_wxl(q, m - a - c, m - a)
            )
            val = log2(tot) + retry
            if val < best[0]:
                best = (val, a, c)
    return best


# --- Structured quotient-ring QR-UOV target-quotient toy (q=31, ell=3, f=X^3-X-1, V=3, M=2) ---
Q_TOY = 31
ELL_TOY = 3
V_TOY = 3
M_TOY = 2
N_TOY = V_TOY + M_TOY
NVARS_TOY = ELL_TOY * N_TOY  # 15
NEQS_TOY = ELL_TOY * M_TOY   # 6
B_TOY = 1

INV_31 = [0] + [pow(x, Q_TOY - 2, Q_TOY) for x in range(1, Q_TOY)]
SQRT_31: dict[int, int] = {0: 0}
for _r in range(1, Q_TOY):
    SQRT_31.setdefault((_r * _r) % Q_TOY, _r)


def _kmul31(a: tuple[int, int, int], b: tuple[int, int, int]) -> tuple[int, int, int]:
    # F_31[X] / (X^3 - X - 1): X^3 = X + 1.
    c0 = a[0] * b[0]
    c1 = a[0] * b[1] + a[1] * b[0]
    c2 = a[0] * b[2] + a[1] * b[1] + a[2] * b[0]
    c3 = a[1] * b[2] + a[2] * b[1]
    c4 = a[2] * b[2]
    c1 += c4
    c2 += c4
    c0 += c3
    c1 += c3
    return (c0 % Q_TOY, c1 % Q_TOY, c2 % Q_TOY)


_XP31 = [(1, 0, 0)]
for _ in range(1, 2 * ELL_TOY):
    _XP31.append(_kmul31(_XP31[-1], (0, 1, 0)))
W_TOY = [[_XP31[i + j][0] for j in range(ELL_TOY)] for i in range(ELL_TOY)]


def _expand_block31(A: list[list[tuple[int, int, int]]]) -> list[list[int]]:
    rows, cols = len(A), len(A[0])
    out = [[0] * (cols * ELL_TOY) for _ in range(rows * ELL_TOY)]
    for i in range(rows):
        for j in range(cols):
            g = A[i][j]
            c0 = g
            c1 = _kmul31(g, (0, 1, 0))
            c2 = _kmul31(c1, (0, 1, 0))
            phi_g = [
                [c0[0], c1[0], c2[0]],
                [c0[1], c1[1], c2[1]],
                [c0[2], c1[2], c2[2]],
            ]
            for a in range(ELL_TOY):
                for b in range(ELL_TOY):
                    out[i * ELL_TOY + a][j * ELL_TOY + b] = (
                        W_TOY[a][0] * phi_g[0][b]
                        + W_TOY[a][1] * phi_g[1][b]
                        + W_TOY[a][2] * phi_g[2][b]
                    ) % Q_TOY
    return out


def _toy_public_map(rng: random.Random) -> list[list[list[int]]]:
    def krand() -> tuple[int, int, int]:
        return (rng.randrange(Q_TOY), rng.randrange(Q_TOY), rng.randrange(Q_TOY))

    def kadd(a: tuple[int, int, int], b: tuple[int, int, int]) -> tuple[int, int, int]:
        return ((a[0] + b[0]) % Q_TOY, (a[1] + b[1]) % Q_TOY, (a[2] + b[2]) % Q_TOY)

    def kneg(a: tuple[int, int, int]) -> tuple[int, int, int]:
        return ((-a[0]) % Q_TOY, (-a[1]) % Q_TOY, (-a[2]) % Q_TOY)

    def kmat_mul(A, B):
        out = [[(0, 0, 0) for _ in range(len(B[0]))] for _ in range(len(A))]
        for i in range(len(A)):
            for k in range(len(B)):
                if A[i][k] == (0, 0, 0):
                    continue
                for j in range(len(B[0])):
                    out[i][j] = kadd(out[i][j], _kmul31(A[i][k], B[k][j]))
        return out

    Sd = [[krand() for _ in range(M_TOY)] for _ in range(V_TOY)]
    SdT = [list(col) for col in zip(*Sd)]
    Ps = []
    for _ in range(NEQS_TOY):
        P1 = [[(0, 0, 0)] * V_TOY for _ in range(V_TOY)]
        for i in range(V_TOY):
            for j in range(i, V_TOY):
                P1[i][j] = P1[j][i] = krand()
        P2 = [[krand() for _ in range(M_TOY)] for _ in range(V_TOY)]
        P2T = [list(col) for col in zip(*P2)]
        t1 = kmat_mul(kmat_mul(SdT, P1), Sd)
        t2 = kmat_mul(P2T, Sd)
        t3 = kmat_mul(SdT, P2)
        P = [[(0, 0, 0)] * N_TOY for _ in range(N_TOY)]
        for i in range(V_TOY):
            for j in range(V_TOY):
                P[i][j] = P1[i][j]
            for j in range(M_TOY):
                P[i][V_TOY + j] = P[V_TOY + j][i] = P2[i][j]
        for i in range(M_TOY):
            for j in range(M_TOY):
                P[V_TOY + i][V_TOY + j] = kadd(kneg(t1[i][j]), kadd(t2[i][j], t3[i][j]))
        Ps.append(_expand_block31(P))
    return Ps


def _qform31(x: list[int] | tuple[int, ...], A: list[list[int]], y: list[int] | tuple[int, ...] | None = None) -> int:
    if y is None:
        y = x
    n = len(x)
    acc = 0
    for i in range(n):
        xi = x[i]
        if xi:
            row = A[i]
            acc += xi * sum(row[j] * y[j] for j in range(n))
    return acc % Q_TOY


def _rank31(rows: list[list[int]]) -> int:
    A = [row[:] for row in rows]
    r = 0
    ncols = len(A[0]) if A else 0
    for c in range(ncols):
        p = next((i for i in range(r, len(A)) if A[i][c]), None)
        if p is None:
            continue
        A[r], A[p] = A[p], A[r]
        inv_piv = INV_31[A[r][c]]
        A[r] = [(v * inv_piv) % Q_TOY for v in A[r]]
        for i in range(len(A)):
            if i != r and A[i][c]:
                f = A[i][c]
                A[i] = [(A[i][j] - f * A[r][j]) % Q_TOY for j in range(ncols)]
        r += 1
        if r == len(A):
            break
    return r


def _nullspace31(rows: list[list[int]], ncols: int) -> list[list[int]]:
    A = [row[:] for row in rows]
    r = 0
    pivots = []
    for c in range(ncols):
        p = next((i for i in range(r, len(A)) if A[i][c]), None)
        if p is None:
            continue
        A[r], A[p] = A[p], A[r]
        inv_piv = INV_31[A[r][c]]
        A[r] = [(v * inv_piv) % Q_TOY for v in A[r]]
        for i in range(len(A)):
            if i != r and A[i][c]:
                f = A[i][c]
                A[i] = [(A[i][j] - f * A[r][j]) % Q_TOY for j in range(ncols)]
        pivots.append(c)
        r += 1
        if r == len(A):
            break
    piv_set = set(pivots)
    basis = []
    for f in range(ncols):
        if f in piv_set:
            continue
        vec = [0] * ncols
        vec[f] = 1
        for idx, p in enumerate(pivots):
            vec[p] = (-A[idx][f]) % Q_TOY
        basis.append(vec)
    return basis


def _find_isotropic_pair31(Q0: list[list[int]], Q1: list[list[int]], lin: list[list[int]], rng: random.Random) -> list[int]:
    K = _nullspace31(lin, NVARS_TOY)
    dim = len(K)
    if dim < 3:
        raise RuntimeError("kernel too small")
    for _ in range(120):
        if dim > 3:
            sub = []
            for _s in range(3):
                cs = [rng.randrange(Q_TOY) for _ in range(dim)]
                sub.append([sum(cs[k] * K[k][j] for k in range(dim)) % Q_TOY for j in range(NVARS_TOY)])
        else:
            sub = K
        # Restrict Q0, Q1 to 3x3 on sub = (b0, b1, b2) and solve Q0(c0*b0 + c1*b1 + b2) = Q1(...) = 0.
        g0 = [[_qform31(sub[a], Q0, sub[b]) for b in range(3)] for a in range(3)]
        g1 = [[_qform31(sub[a], Q1, sub[b]) for b in range(3)] for a in range(3)]
        a0 = g0[0][0]
        for c1 in range(Q_TOY):
            # In c0: a0*c0^2 + 2*b_lin*c0 + c_const == 0 (mod 31)
            b_lin = (g0[0][1] * c1 + g0[0][2]) % Q_TOY
            c_const = (g0[1][1] * c1 * c1 + 2 * g0[1][2] * c1 + g0[2][2]) % Q_TOY
            if a0 == 0:
                c0_list = [((-c_const) * INV_31[(2 * b_lin) % Q_TOY]) % Q_TOY] if b_lin else []
            else:
                disc = (b_lin * b_lin - a0 * c_const) % Q_TOY
                if disc not in SQRT_31:
                    continue
                rt = SQRT_31[disc]
                inv_a0 = INV_31[a0]
                c0_list = [((-b_lin + rt) * inv_a0) % Q_TOY, ((-b_lin - rt) * inv_a0) % Q_TOY]
            for c0 in c0_list:
                val1 = (
                    g1[0][0] * c0 * c0 + g1[1][1] * c1 * c1 + g1[2][2]
                    + 2 * (g1[0][1] * c0 * c1 + g1[0][2] * c0 + g1[1][2] * c1)
                ) % Q_TOY
                if val1 == 0:
                    vec = [(c0 * sub[0][j] + c1 * sub[1][j] + sub[2][j]) % Q_TOY for j in range(NVARS_TOY)]
                    if any(vec):
                        return vec
    raise RuntimeError("no isotropic vector")


def _hilbert_3x3(quad_coeffs: list[tuple[int, ...]]) -> list[int]:
    # Monomials of degree d in 3 vars: d=0(1), d=1(3), d=2(6), d=3(10), d=4(15).
    mons2 = [(2, 0, 0), (1, 1, 0), (1, 0, 1), (0, 2, 0), (0, 1, 1), (0, 0, 2)]
    out = [1, 3]
    for d in (2, 3, 4):
        md = [(i, j, d - i - j) for i in range(d, -1, -1) for j in range(d - i, -1, -1)]
        pos = {m: idx for idx, m in enumerate(md)}
        dm = d - 2
        mults = [(i, j, dm - i - j) for i in range(dm, -1, -1) for j in range(dm - i, -1, -1)]
        rows = []
        for mu in mults:
            for qc in quad_coeffs:
                row = [0] * len(md)
                for idx2, m2 in enumerate(mons2):
                    if qc[idx2]:
                        row[pos[(mu[0] + m2[0], mu[1] + m2[1], mu[2] + m2[2])]] = qc[idx2]
                rows.append(row)
        out.append(len(md) - _rank31(rows))
    return out


def run_structured_tq_toy(num_seeds: int = 20, base_seed: int = 20261211) -> dict:
    """Run num_seeds deterministic structured quotient-ring target-quotient trials."""
    m_prime = NEQS_TOY - 1  # 5
    ny = m_prime - B_TOY    # 4
    assert hashimoto_admissible(NVARS_TOY - 1, m_prime, B_TOY)

    total_target_attempts = 0
    for offset in range(num_seeds):
        rng = random.Random(base_seed + offset)
        Ps = _toy_public_map(rng)
        solved_seed = False
        for _attempt in range(80):
            total_target_attempts += 1
            target = [rng.randrange(Q_TOY) for _ in range(NEQS_TOY)]
            r_idx = next((i for i, ti in enumerate(target) if ti != 0), None)
            if r_idx is None:
                continue
            tr = target[r_idx]
            Qs = [
                [[(tr * Ps[i][a][b] - target[i] * Ps[r_idx][a][b]) % Q_TOY for b in range(NVARS_TOY)] for a in range(NVARS_TOY)]
                for i in range(NEQS_TOY) if i != r_idx
            ]
            # Centrifugation on Q0, Q1 for O0 of dim ny = 4.
            O0: list[list[int]] = []
            ok_cent = False
            for _ in range(15):
                O0 = []
                try:
                    for _step in range(ny):
                        lin = [
                            [sum(o[r] * A[r][c] for r in range(NVARS_TOY)) % Q_TOY for c in range(NVARS_TOY)]
                            for o in O0 for A in (Qs[0], Qs[1])
                        ] + list(O0)
                        O0.append(_find_isotropic_pair31(Qs[0], Qs[1], lin, rng))
                    if _rank31(O0) == ny:
                        ok_cent = True
                        break
                except RuntimeError:
                    pass
            if not ok_cent:
                continue

            # Ot of dim B + 1 = 2 (homogeneous z0, z1=1), Q0-orthogonal to O0.
            K = _nullspace31(
                [[sum(o[r] * Qs[0][r][c] for r in range(NVARS_TOY)) % Q_TOY for c in range(NVARS_TOY)] for o in O0],
                NVARS_TOY,
            )
            Ot: list[list[int]] = []
            cur = list(O0)
            for _ in range(80):
                cs = [rng.randrange(Q_TOY) for _ in range(len(K))]
                cand = [sum(cs[k] * K[k][j] for k in range(len(K))) % Q_TOY for j in range(NVARS_TOY)]
                if _rank31(cur + [cand]) == len(cur) + 1:
                    Ot.append(cand)
                    cur.append(cand)
                    if len(Ot) == B_TOY + 1:
                        break
            if len(Ot) != B_TOY + 1:
                continue

            O = O0 + Ot  # 6 basis vectors
            Qt = [[[_qform31(O[a], A, O[b]) for b in range(6)] for a in range(6)] for A in Qs]
            a2, a1, a0 = Qt[0][4][4], Qt[0][4][5], Qt[0][5][5]
            z0_list = [z0 for z0 in range(Q_TOY) if (a2 * z0 * z0 + 2 * a1 * z0 + a0) % Q_TOY == 0]

            for z0 in z0_list:
                A1 = Qt[1]
                coeff = [(2 * (A1[i][4] * z0 + A1[i][5])) % Q_TOY for i in range(ny)]
                const = (A1[4][4] * z0 * z0 + 2 * A1[4][5] * z0 + A1[5][5]) % Q_TOY
                piv = next((i for i, c in enumerate(coeff) if c != 0), None)
                if piv is None:
                    continue
                free = [i for i in range(ny) if i != piv]
                assert len(free) == 3  # 3 x 3 projective quotient residual
                invc = INV_31[coeff[piv]]
                alpha0 = (-const * invc) % Q_TOY
                alpha = [(-coeff[j] * invc) % Q_TOY for j in free]

                # Build affine map w(u0, u1, u2) = w0 + u0*w_cols[0] + u1*w_cols[1] + u2*w_cols[2] in F_31^6.
                w0 = [0] * 6
                w0[piv] = alpha0
                w0[4] = z0
                w0[5] = 1
                w_cols = [[0] * 6 for _ in range(3)]
                for k_idx, j_idx in enumerate(free):
                    w_cols[k_idx][j_idx] = 1
                    w_cols[k_idx][piv] = alpha[k_idx]

                # Express each of the 3 residual equations Qt[2], Qt[3], Qt[4] directly in (u0, u1, u2).
                polys = []
                quad_tops = []
                for ei in (2, 3, 4):
                    R = Qt[ei]
                    q00 = _qform31(w_cols[0], R)
                    q11 = _qform31(w_cols[1], R)
                    q22 = _qform31(w_cols[2], R)
                    q01 = (2 * _qform31(w_cols[0], R, w_cols[1])) % Q_TOY
                    q02 = (2 * _qform31(w_cols[0], R, w_cols[2])) % Q_TOY
                    q12 = (2 * _qform31(w_cols[1], R, w_cols[2])) % Q_TOY
                    l0 = (2 * _qform31(w_cols[0], R, w0)) % Q_TOY
                    l1 = (2 * _qform31(w_cols[1], R, w0)) % Q_TOY
                    l2 = (2 * _qform31(w_cols[2], R, w0)) % Q_TOY
                    c00 = _qform31(w0, R)
                    polys.append((q00, q01, q02, q11, q12, q22, l0, l1, l2, c00))
                    quad_tops.append((q00, q01, q02, q11, q12, q22))

                if _hilbert_3x3(quad_tops) != [1, 3, 3, 1, 0]:
                    continue

                p0 = polys[0]
                p1, p2 = polys[1], polys[2]
                a_u2 = p0[5]
                for u0 in range(Q_TOY):
                    for u1 in range(Q_TOY):
                        # p0 in u2: a_u2*u2^2 + b_u2*u2 + c_u2 == 0
                        b_u2 = (p0[2] * u0 + p0[4] * u1 + p0[8]) % Q_TOY
                        c_u2 = (p0[0] * u0 * u0 + p0[1] * u0 * u1 + p0[3] * u1 * u1 + p0[6] * u0 + p0[7] * u1 + p0[9]) % Q_TOY
                        if a_u2 == 0:
                            u2_cands = [((-c_u2) * INV_31[b_u2]) % Q_TOY] if b_u2 else (range(Q_TOY) if c_u2 == 0 else ())
                        else:
                            # a_u2*u2^2 + b_u2*u2 + c_u2 = 0 -> (2*a_u2*u2 + b_u2)^2 = b_u2^2 - 4*a_u2*c_u2
                            disc = (b_u2 * b_u2 - 4 * a_u2 * c_u2) % Q_TOY
                            if disc not in SQRT_31:
                                continue
                            rt = SQRT_31[disc]
                            inv2a = INV_31[(2 * a_u2) % Q_TOY]
                            u2_cands = [((-b_u2 + rt) * inv2a) % Q_TOY] if rt == 0 else [
                                ((-b_u2 + rt) * inv2a) % Q_TOY,
                                ((-b_u2 - rt) * inv2a) % Q_TOY,
                            ]
                        for u2 in u2_cands:
                            ev1 = (
                                p1[0] * u0 * u0 + p1[1] * u0 * u1 + p1[2] * u0 * u2
                                + p1[3] * u1 * u1 + p1[4] * u1 * u2 + p1[5] * u2 * u2
                                + p1[6] * u0 + p1[7] * u1 + p1[8] * u2 + p1[9]
                            ) % Q_TOY
                            if ev1 != 0:
                                continue
                            ev2 = (
                                p2[0] * u0 * u0 + p2[1] * u0 * u1 + p2[2] * u0 * u2
                                + p2[3] * u1 * u1 + p2[4] * u1 * u2 + p2[5] * u2 * u2
                                + p2[6] * u0 + p2[7] * u1 + p2[8] * u2 + p2[9]
                            ) % Q_TOY
                            if ev2 != 0:
                                continue
                            w = [(w0[j] + u0 * w_cols[0][j] + u1 * w_cols[1][j] + u2 * w_cols[2][j]) % Q_TOY for j in range(6)]
                            v = [sum(O[j][i] * w[j] for j in range(6)) % Q_TOY for i in range(NVARS_TOY)]
                            assert any(v)
                            b_val = (_qform31(v, Ps[r_idx]) * INV_31[tr]) % Q_TOY
                            if b_val == 0 or b_val not in SQRT_31:
                                continue
                            lam = SQRT_31[INV_31[b_val]]
                            s_pos = tuple((lam * x) % Q_TOY for x in v)
                            s_neg = tuple((-lam * x) % Q_TOY for x in v)
                            assert s_pos != s_neg
                            s = min(s_pos, s_neg)
                            neg_s = tuple((-x) % Q_TOY for x in s)
                            assert all(_qform31(s, Ps[i]) == target[i] for i in range(NEQS_TOY))
                            assert neg_s > s
                            solved_seed = True
                            break
                        if solved_seed:
                            break
                    if solved_seed:
                        break
                if solved_seed:
                    break
            if solved_seed:
                break
        if not solved_seed:
            raise RuntimeError(f"seed {base_seed + offset} failed")

    return {"seeds_passed": num_seeds, "avg_target_attempts": total_target_attempts / num_seeds}


def main() -> int:
    poisson_restart_bits = -log2(1 - 1 / e)
    assert abs(poisson_restart_bits - 0.6617) < 0.001
    retry_127 = -log2(63 / 127)
    assert abs(retry_127 - 1.011405) < 1e-6

    expected_focus = {
        # name: (dir_b, dir_res, dir_w237, tq_b, tq_res, tq_raw_w237, tq_tot_w237, tq_tot_w281)
        "1q127L10": (10, 49, 141.95, 10, 48, 140.07, 141.08, 146.91),
        "1q127L3": (2, 51, 148.64, 2, 50, 143.66, 144.67, 153.22),
        "3q127L3": (2, 75, 208.74, 2, 74, 204.85, 205.86, 218.77),
        "3q127L10": (9, 80, 220.98, 9, 79, 219.24, 220.25, 231.71),
        "5q127L3": (1, 103, 278.92, 2, 101, 272.98, 273.99, 291.46),
        "5q127L10": (9, 100, 270.05, 9, 99, 268.38, 269.39, 286.86),
        "5q31L10": (9, 110, 273.90, 9, 109, 272.25, 273.30, 288.76),
    }

    below_direct = []
    below_tq = []
    below_w281 = []

    print("== All 15 Round-3 QR-UOV sets: Direct Hashimoto(0)->PXL vs. Target Quotient->Hashimoto(0)->PXL ==")
    print("set       (n,m)      tgt  TW->PXL  dir(b->res)  dir_w237  TQ(b->res)  TQ_w237  margin   +Poiss   TQ_w281")
    for name, q, n, m, target in ALL_SETS:
        tw_res = m - (n // m - 1)
        tw_g = pxl(q, tw_res, tw_res, 2.37)[0]
        d237 = best_hashimoto_pxl(q, n, m, 2.37)
        tq237 = best_hashimoto_pxl(q, n - 1, m - 1, 2.37)
        tq281 = pxl(q, tq237["residual"], tq237["residual"], 2.81)[0]
        retry_q = -log2((q - 1) / (2 * q))
        tq_tot_237 = tq237["res_gates"] + retry_q
        tq_tot_281 = tq281 + retry_q

        # Verify subproblem work is negligible (< 0.001 bit) on every below-target set.
        if tq_tot_237 < target:
            assert tq237["full_gates"] - tq237["res_gates"] < 0.001

        if d237["res_gates"] < target:
            below_direct.append(name)
        if tq_tot_237 < target:
            below_tq.append(name)
        if tq_tot_281 < target or pxl(q, d237["residual"], d237["residual"], 2.81)[0] < target:
            below_w281.append(name)

        if name in expected_focus:
            eb_d, eres_d, eg_d, eb_tq, eres_tq, eraw_tq, etot_tq, ew281_tq = expected_focus[name]
            assert (d237["b"], d237["residual"]) == (eb_d, eres_d)
            assert abs(d237["res_gates"] - eg_d) < 0.01
            assert (tq237["b"], tq237["residual"]) == (eb_tq, eres_tq)
            assert abs(tq237["res_gates"] - eraw_tq) < 0.01
            assert abs(tq_tot_237 - etot_tq) < 0.01
            assert abs(tq_tot_281 - ew281_tq) < 0.01

        print(
            f"{name:9s} ({n:4d},{m:3d}) {target:3d}  {tw_g:7.2f}  "
            f"{d237['b']:2d}->{d237['residual']:3d}      {d237['res_gates']:8.2f}  "
            f"{tq237['b']:2d}->{tq237['residual']:3d}     {tq_tot_237:7.2f}  "
            f"{tq_tot_237 - target:+6.2f}  {tq_tot_237 + poisson_restart_bits:7.2f}  {tq_tot_281:8.2f}"
        )

    assert below_direct == ["1q127L10", "5q127L10"], below_direct
    assert below_tq == ["1q127L10", "3q127L3", "5q127L10"], below_tq
    assert below_w281 == [], below_w281

    wxl_min, wxl_a, wxl_c = sakata_takagi_tq_wxl_1q127l10()
    assert (wxl_a, wxl_c) == (13, 5) and abs(wxl_min - 149.05) < 0.01
    print(
        f"== Sakata-Takagi Table 6 TQ+Hashimoto->WXL check on 1q127L10: "
        f"(a,c)=({wxl_a},{wxl_c}) -> 2^{wxl_min:.2f} gates ({wxl_min - 143:+.2f}) =="
    )

    toy = run_structured_tq_toy(num_seeds=20, base_seed=20261211)
    assert toy["seeds_passed"] == 20
    print(
        f"== Structured quotient-ring TQ toy (q=31, ell=3, V=3, M=2 -> 3x3 residual, min_lex canonical sign): "
        f"{toy['seeds_passed']}/20 seeds passed (avg target attempts={toy['avg_target_attempts']:.2f}) =="
    )
    print("PASS: QR-UOV-4 formula, 15-set sweep, and 20-seed structured target-quotient checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
