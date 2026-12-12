#!/usr/bin/env python3
"""Recompute the UOV-2 direct-forgery RAM gate and memory estimates on Round 3 UOV:
  1. Specification §4.2 Hashimoto-WXL (W_U) before and after Ostuzzi's target-quotient
     reduction (ePrint 2026/2247 §6; Sakata and Takagi, ePrint 2026/3056 Table 2)
     across all four Round-3 sets (uov-Ip, uov-Is, uov-III, uov-V).
  2. Polynomial XL (Furue and Kudo, ePrint 2021/1609) on uov-Ip's direct 44x44
     Thomae-Wolf core and 43x43 Target-Quotient + Thomae-Wolf core.
  3. Two-stage F4 learning and replay (Suo, Liu, Chen, and Wang, ePrint 2026/3150)
     on both the 44x44 and 43x43 GF(256) cores (with and without Moreno-Socias).

Pure Python 3 standard library only; runs even when UOV/submission/ is absent.
"""

from __future__ import annotations

from functools import lru_cache
from math import comb, log2
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PARAMS_H = ROOT / "UOV/submission/UOV-R3/Reference_Implementation/Ip/params.h"

UOV_SETS = (
    # name, q, n, m, target_bits, exp_direct_wu, exp_direct_ac, exp_tq_wu, exp_tq_ac
    ("uov-Ip", 256, 119, 45, 143, 146.804, (2, 5), 142.197, (2, 4)),
    ("uov-Is", 16, 160, 64, 143, 162.464, (2, 10), 160.428, (2, 9)),
    ("uov-III", 256, 193, 72, 207, 216.770, (2, 7), 212.406, (2, 6)),
    ("uov-V", 256, 259, 96, 272, 277.864, (1, 0), 275.417, (2, 8)),
)


def series(a: int, b: int, dmax: int = 100) -> list[int]:
    """Coefficients of (1-z)^a (1+z)^b, allowing negative a."""
    if a >= 0:
        left = [(-1) ** i * comb(a, i) if i <= a else 0 for i in range(dmax + 1)]
    else:
        left = [comb(-a - 1 + i, i) for i in range(dmax + 1)]
    right = [comb(b, i) if i <= b else 0 for i in range(dmax + 1)]
    return [sum(left[i] * right[d - i] for i in range(d + 1)) for d in range(dmax + 1)]


def hilbert_coeff(nvars_denom: int, equations: int, degree: int) -> int:
    """[z^degree] (1 - z^2)^equations / (1 - z)^nvars_denom."""
    return sum(
        (-1) ** j
        * comb(equations, j)
        * comb(degree - 2 * j + nvars_denom - 1, nvars_denom - 1)
        for j in range(min(equations, degree // 2) + 1)
    )


def hilbert_prefix(equations: int, j_vars: int) -> list[int]:
    """Positive truncation [z^b] ((1 - z^2)^s / (1 - z)^j)_+."""
    coeffs = series(equations - j_vars, equations, dmax=2 * equations + 5)
    out = []
    for c in coeffs:
        if c <= 0:
            break
        out.append(c)
    return out


@lru_cache(None)
def solving_degree_xl(nvars: int, equations: int) -> int:
    """Smallest d >= 1 with [t^d] (1 - t^2)^equations / (1 - t)^(nvars + 1) <= 0."""
    assert equations >= nvars + 1
    for d in range(1, 3 * equations + 10):
        if hilbert_coeff(nvars + 1, equations, d) <= 0:
            return d
    raise RuntimeError(f"no solving degree for ({nvars}, {equations})")


@lru_cache(None)
def mq_wu_for_k(q: int, nvars: int, equations: int, k: int) -> tuple[float, int, int, int]:
    """UOV-spec §4.2 hybrid Wiedemann-XL gate cost for a fixed guess count k."""
    r = round(log2(q))
    g_q = 2 * r * r + r
    nn = nvars - k
    d = solving_degree_xl(nn, equations)
    cols = comb(nn + d, d)
    cost = (q ** k) * 3 * comb(nn + 2, 2) * (cols ** 2) * g_q
    return cost, k, d, cols


@lru_cache(None)
def mq_wu(q: int, nvars: int, equations: int) -> tuple[float, int, int, int]:
    """UOV-spec §4.2 MQ(q; n, m) minimized over admissible guess counts k."""
    if nvars <= 0 or equations <= 0:
        return 0.0, 0, 0, 0
    k_min = max(0, nvars - equations + 1)
    return min(
        (mq_wu_for_k(q, nvars, equations, k) for k in range(k_min, nvars + 1)),
        key=lambda item: item[0],
    )


def hashimoto_wu(q: int, nvars: int, equations: int) -> dict:
    """UOV-spec §4.2 Hashimoto + hybrid Wiedemann-XL gate cost W_U."""
    best = None
    for a in range(1, equations):
        for c in range(0, equations - a):
            need_n = max(
                (a + 1) * (equations - c - a + 1),
                a * (equations - c) - (a - 1) ** 2 + c,
            )
            if nvars < need_n:
                continue
            c_aa = mq_wu(q, a, a)[0]
            c_a1 = mq_wu(q, a - 1, a - 1)[0] if a > 1 else 0.0
            c_rem, k_rem, d_rem, cols_rem = mq_wu(q, equations - a - c, equations - a)
            tot = (equations - a - c + 1) * c_aa + (q ** c) * (c_a1 + c_rem)
            cand = {
                "gates": tot,
                "log2_gates": log2(tot),
                "a": a,
                "c": c,
                "k": k_rem,
                "degree": d_rem,
                "cols": cols_rem,
                "log2_cols": log2(cols_rem),
                "rem_n": equations - a - c,
                "rem_m": equations - a,
            }
            if best is None or tot < best["gates"]:
                best = cand
    assert best is not None
    return best


def solving_degree(variables: int, equations: int) -> int:
    coefficients = series(equations - variables - 1, equations)
    return next(d for d in range(2, len(coefficients)) if coefficients[d] <= 1)


def alpha(variables: int, equations: int, degree: int) -> int:
    coefficients = series(equations - variables, equations)
    return sum(max(coefficients[d], 0) for d in range(degree + 1))


def pxl(q: int, variables: int, equations: int, omega: float) -> dict:
    best = None
    for guessed in range(1, variables):
        remaining = variables - guessed
        degree = solving_degree(remaining, equations)
        dimension = alpha(remaining, equations, degree)
        linearize_one = (
            guessed * guessed * dimension
            * comb(remaining + degree, degree)
            * comb(variables + degree, degree)
        )
        fix = (q ** guessed) * dimension * dimension * comb(guessed + degree, degree)
        linearize_two = (q ** guessed) * (dimension ** omega)
        cost = log2(linearize_one + fix + linearize_two)
        candidate = {
            "field_operations": cost,
            "guessed": guessed,
            "degree": degree,
            "alpha": log2(dimension),
            "memory_bits": (
                log2(comb(guessed + degree, degree))
                + 2 * log2(comb(remaining + degree, degree))
                + log2(log2(q))
            ),
        }
        if best is None or cost < best["field_operations"]:
            best = candidate
    assert best is not None
    return best


def two_stage_f4_ms(m: int, omegas: tuple[float, ...], mq: int = 107, sq: int = 115, log2q: int = 8) -> dict:
    """Exact two-stage F4 learning + affine replay model of Suo, Liu, Chen, and Wang
    (ePrint 2026/3150, Theorem 5.1, eq. (5.1), Appendices C.3.2, C.3.5, C.4.2, F.3)
    on an m x m square MQ core under the Moreno-Socias almost-revlex staircase."""
    hp = {j: hilbert_prefix(m, j) for j in range(1, m + 1)}
    dj = {j: len(hp[j]) - 1 for j in range(1, m + 1)}

    def h_val(j: int, b: int) -> int:
        return hp[j][b] if 0 <= b < len(hp[j]) else 0

    gamma = {(e, j): max(0, h_val(j, e - 1) - h_val(j, e)) for e in range(2, m + 3) for j in range(1, m + 1)}
    ge = {e: sum(gamma[(e, j)] for j in range(1, m + 1)) for e in range(2, m + 3)}
    sigma = {d: sum(gamma[(d - 1, j)] * (j - 1) for j in range(2, m + 1)) for d in range(3, m + 3)}

    def entering_cap(j: int, t: int) -> int:
        if j < 3:
            return t
        off_a = t - dj[j - 1] - 2
        if off_a <= 0:
            return t

        def p_of(off: int) -> int:
            target = h_val(j, dj[j - 1] + off)
            return next(p for p in range(dj[j] + 1) if h_val(j, p) >= target)

        pa = p_of(off_a)
        wit = (dj[j] - dj[j - 1] >= 2) and any((3 + pa - p_of(z)) in (0, 1) for z in range(off_a))
        return min(t, pa + 2 + (1 if wit else 0))

    ecap = {(j, t): entering_cap(j, t) for j in range(1, m) for t in range(dj[j] + 3)}
    base_h = {
        (e, j): h_val(m, e) + sum(gamma[(e, ii)] for ii in range(j + 1, m + 1))
        for e in range(2, m + 2) for j in range(1, m + 1)
    }
    base_a = {
        (e, j): sum(h_val(m, bb) for bb in range(e + 1)) + sum(gamma[(e, ii)] for ii in range(j + 1, m + 1))
        for e in range(2, m + 2) for j in range(1, m + 1)
    }

    max_e = m + 2
    width = m + 6

    def step_var(wh: list[list[int]], wa: list[list[int]], j: int, max_t: int) -> tuple[list[list[int]], list[list[int]]]:
        t_lim = min(max_t, m + 5)
        nwh = [[0] * width for _ in range(max_e)]
        nwa = [[0] * width for _ in range(max_e)]
        if j > 1:
            for e in range(2, max_e):
                rh = wh[e]
                if not any(rh):
                    continue
                ra = wa[e]
                psh = [0] * (width + 1)
                psa = [0] * (width + 1)
                sh = sa = 0
                for idx in range(width):
                    sh += rh[idx]
                    sa += ra[idx]
                    psh[idx + 1] = sh
                    psa[idx + 1] = sa
                oh = nwh[e]
                oa = nwa[e]
                for t in range(t_lim + 1):
                    ac = ecap[(j, t)] + 1
                    oh[t] = psh[ac]
                    oa[t] = psa[ac]
        for t in range(t_lim + 1):
            ac = ecap[(j, t)]
            for e in range(2, min(max_e - 1, t) + 1):
                if gamma[(e, j)] == 0:
                    continue
                upper = h_val(j, e - 1) if j == 1 else min(h_val(j, e - 1), h_val(j, min(ac, dj[j - 1])))
                n_adm = max(0, upper - h_val(j, e))
                if n_adm > 0:
                    tri = n_adm * (n_adm + 1) // 2
                    nwh[e][t] += n_adm * base_h[(e, j)] + tri
                    nwa[e][t] += n_adm * base_a[(e, j)] + tri
        return nwh, nwa

    def to_prefix_sums(wh: list[list[int]], wa: list[list[int]]) -> tuple[list[list[int]], list[list[int]]]:
        psh = [[0] * (width + 1) for _ in range(max_e)]
        psa = [[0] * (width + 1) for _ in range(max_e)]
        for e in range(2, max_e):
            sh = sa = 0
            rh = wh[e]
            ra = wa[e]
            for idx in range(width):
                sh += rh[idx]
                sa += ra[idx]
                psh[e][idx + 1] = sh
                psa[e][idx + 1] = sa
        return psh, psa

    wh0 = [[0] * width for _ in range(max_e)]
    wa0 = [[0] * width for _ in range(max_e)]
    for j in range(1, m):
        wh0, wa0 = step_var(wh0, wa0, j, dj[j] + 2)
    base_psh, base_psa = to_prefix_sums(wh0, wa0)

    dj_only_states: dict[int, tuple[list[list[int]], list[list[int]]]] = {
        0: ([[0] * width for _ in range(max_e)], [[0] * width for _ in range(max_e)])
    }
    wh_d, wa_d = dj_only_states[0]
    for j in range(1, m):
        wh_d, wa_d = step_var(wh_d, wa_d, j, dj[j])
        dj_only_states[j] = (wh_d, wa_d)

    active_ls = sorted({lv for d in range(3, m + 3) for lv in range(2, m + 1) if gamma[(d - 1, lv)] > 0})
    max_active_l = max(active_ls)
    pair_profiles: dict[tuple[int, int], tuple[list[list[int]], list[list[int]]]] = {}
    for iv in range(1, max_active_l):
        wh_1, wa_1 = dj_only_states[iv - 1]
        for lv in active_ls:
            if lv <= iv:
                continue
            wh_cur, wa_cur = wh_1, wa_1
            for j in range(iv, m):
                wh_cur, wa_cur = step_var(wh_cur, wa_cur, j, dj[j] + (1 if j < lv else 2))
            pair_profiles[(iv, lv)] = to_prefix_sums(wh_cur, wa_cur)

    def eval_from_ps(ps: list[list[int]], d: int, affine: bool) -> int:
        kd = 2 * d if d <= (m // 2) + 2 else m + 3
        bs = range(2, d + 1) if affine else (d,)
        tot = 0
        for b in bs:
            ldb = min(b, kd - (1 if b < d else 0) - b)
            if ldb >= 0:
                for e in range(2, min(d - 1, b) + 1):
                    tot += ps[e][ldb + 1]
                    if gamma[(e, m)] > 0:
                        upper = min(h_val(m, e - 1), h_val(m, min(ldb, dj[m - 1])))
                        n_adm = max(0, upper - h_val(m, e))
                        if n_adm > 0:
                            tri = n_adm * (n_adm + 1) // 2
                            b_len = base_a[(e, m)] if affine else base_h[(e, m)]
                            tot += n_adm * b_len + tri
        return tot

    a_col = [1] + [0] * (m + 5)
    for j in range(1, m):
        na = [0] * width
        for v in range(min(dj[j] + 2, m + 5) + 1):
            na[v] = sum(a_col[: ecap[(j, v)] + 1])
        a_col = na

    def col_p(t: int) -> int:
        return 0 if t < 0 else sum(a_col[: min(t, len(a_col) - 1) + 1])

    rounds = []
    for d in range(3, m + 3):
        u_all = sigma[d]
        if u_all == 0:
            continue
        kd = 2 * d if d <= (m // 2) + 2 else m + 3
        ch = col_p(min(d, kd - d))
        vh = h_val(m, d) + ge[d]
        bh = ch - vh
        zh = ge[d]
        lh = max(h_val(m, d), max(h_val(m, e) + ge[e] for e in range(2, min(d, m + 1) + 1)))
        w0_h = eval_from_ps(base_psh, d, False)
        uh_sp = sum(
            gamma[(d - 1, lv)] * min(w0_h, eval_from_ps(pair_profiles[(iv, lv)][0], d, False))
            for lv in range(2, m + 1) if gamma[(d - 1, lv)] > 0 for iv in range(1, lv)
        )
        if zh > 0:
            ca = sum(col_p(min(b, kd - (1 if b < d else 0) - b)) for b in range(d + 1))
            va = sum(h_val(m, b) for b in range(d + 1)) + zh
            ba = ca - va
            la = max(
                sum(h_val(m, b) for b in range(d + 1)),
                max(sum(h_val(m, b) for b in range(e + 1)) + ge[e] for e in range(2, min(d, m + 1) + 1)),
            )
            w0_a = eval_from_ps(base_psa, d, True)
            pairs_a = sorted(
                (
                    (min(w0_a, eval_from_ps(pair_profiles[(iv, lv)][1], d, True)), gamma[(d - 1, lv)])
                    for lv in range(2, m + 1) if gamma[(d - 1, lv)] > 0 for iv in range(1, lv)
                ),
                reverse=True,
            )
            rem, ua_sp = zh, 0
            for val, cnt in pairs_a:
                take = min(rem, cnt)
                ua_sp += take * val
                rem -= take
                if rem == 0:
                    break
        else:
            ca = va = ba = la = w0_a = ua_sp = 0
        rounds.append((u_all, ch, vh, bh, zh, lh, w0_h, uh_sp, ca, va, ba, la, w0_a, ua_sp))

    out = {}
    conv = log2(2 * log2q * log2q + log2q)
    for om in omegas:
        ah = m * comb(m + 1, 2) * (min(m, comb(m + 1, 2)) ** (om - 2))
        aa = m * comb(m + 2, 2) * (min(m, comb(m + 1, 2)) ** (om - 2))
        l_ops, r_ops = ah, aa
        l_g, r_g = mq * ah, mq * aa
        mem_l, mem_r = m * comb(m + 1, 2), m * comb(m + 2, 2)
        for u_all, ch, vh, bh, zh, lh, w0_h, uh_sp, ca, va, ba, la, w0_a, ua_sp in rounds:
            rh = vh * u_all * (max(1, min(u_all, vh, zh)) ** (om - 2))
            dh = ch * bh * u_all / (min(bh, u_all) ** (3 - om)) if bh > 0 else 0
            ah_sp = w0_h + u_all * lh
            l_ops += rh + min(dh, ah_sp + 2 * uh_sp)
            l_g += mq * rh + min(mq * dh, mq * ah_sp + sq * uh_sp)
            mem_l = max(mem_l, w0_h + u_all * ch)
            if zh > 0:
                ra = va * zh * (max(1, min(zh, va, zh)) ** (om - 2))
                da = ca * ba * zh / (min(ba, zh) ** (3 - om)) if ba > 0 else 0
                aa_sp = w0_a + zh * la
                r_ops += ra + min(da, aa_sp + 2 * ua_sp)
                r_g += mq * ra + min(mq * da, mq * aa_sp + sq * ua_sp)
                mem_r = max(mem_r, w0_a + zh * ca)
        tot = l_ops + r_ops
        out[str(om)] = {
            "learn_exact": round(l_ops),
            "replay_exact": round(r_ops),
            "learn_fops": log2(l_ops),
            "replay_fops": log2(r_ops),
            "field_operations": log2(tot),
            "spec_gates": log2(tot) + conv,
            "circuit_gates": log2(l_g + r_g),
            "peak_coeff_bits": log2(max(mem_l, mem_r) * log2q),
            "replay_coeff_bits": log2(mem_r * log2q),
        }
    return out


def upper_f4_without_ms(s: int, q: int, omega: float) -> dict:
    """Table 30 Panel B general-support Upper-F4 bound without the Moreno-Socias assumption."""
    log2q = log2(q)
    conv = log2(2 * log2q * log2q + log2q)

    def phi(c: int, r: int, nu: int) -> float:
        if nu <= 0:
            return 0.0
        mixed = (c * r * nu / (min(r, nu) ** (3 - omega))) if r > 0 else 0.0
        return mixed + c * (nu ** (omega - 1))

    best = None
    for k in range(0, s):
        r = s - k
        hr = hilbert_prefix(s, r)
        d_top = len(hr) - 1
        hr1 = hilbert_prefix(s, r - 1) if r > 1 else [1]
        dr1 = len(hr1) - 1

        def h_val(b: int) -> int:
            return hr[b] if 0 <= b <= d_top else 0

        def gamma_hat(b: int) -> int:
            if b < 2:
                return 0
            return min(r * h_val(b - 1), comb(r + b - 1, b) - h_val(b))

        ah2 = s * comb(r + 1, 2) * (min(s, comb(r + 1, 2)) ** (omega - 2))
        aa2 = s * comb(r + 2, 2) * (min(s, comb(r + 1, 2)) ** (omega - 2))
        if k == 0:
            ops = ah2 + aa2
            for d in range(3, s + 3):
                deg_u = 2 + min(d - 2, r - d + 2)
                ud = comb(r + deg_u - 1, deg_u)
                pd = (r - 1) * gamma_hat(d - 1)
                cd = ud + comb(r + d - 1, d - 1)
                rd = cd - sum(h_val(b) for b in range(d + 1))
                ops += phi(ud, ud - h_val(d), pd) + phi(cd, rd, min(pd, gamma_hat(d)))
        else:
            ops = aa2
            for d in range(3, d_top + 2):
                deg_u = min(d, dr1 + 2)
                ud = comb(r + deg_u - 1, deg_u)
                pd = (r - 1) * gamma_hat(d - 1)
                cd = ud + comb(r + d - 1, d - 1)
                rd = cd - sum(h_val(b) for b in range(d + 1))
                ops += phi(cd, rd, pd)
            d_q = d_top + 2
            pd_q = (r - 1) * gamma_hat(d_q - 1)
            wd_q = comb(r + d_q, d_q)
            ops += phi(wd_q, wd_q, pd_q)
            for d in range(1, d_top + 2):
                wd = comb(r + d, d)
                td = r * h_val(d - 1)
                ops += (wd ** 2) * td + wd * (td ** (omega - 1))
        fops = k * log2q + log2(ops)
        cand = {"field_operations": fops, "spec_gates": fops + conv, "guessed": k}
        if best is None or fops < best["field_operations"]:
            best = cand
    assert best is not None
    return best


def main() -> int:
    # Optional cross-check against UOV/submission/ when present; passes without it.
    if PARAMS_H.is_file():
        params_text = PARAMS_H.read_text()
        round3_params_ok = (
            "#define _OV256_119_45" in params_text
            and "#define _PUB_N 119" in params_text
            and "#define _PUB_M 45" in params_text
        )
    else:
        round3_params_ok = True

    direct_core = 45 - (119 // 45 - 1)           # 44
    tq_core = 44 - (118 // 44 - 1)               # 43
    retry_256 = -log2(255 / 256)                 # +0.005647 bits
    conversion = log2(2 * 8 * 8 + 8)             # log2(136)

    # 1. Sakata-Takagi (ePrint 2026/3056 Table 2) W_U RAM WXL across all 4 Round-3 UOV sets.
    wu_rows = {}
    wu_ok = True
    for name, q, n, m, target, exp_dir, exp_dir_ac, exp_tq, exp_tq_ac in UOV_SETS:
        d_res = hashimoto_wu(q, n, m)
        tq_res = hashimoto_wu(q, n - 1, m - 1)
        retry_q = -log2((q - 1) / q)
        tq_total = tq_res["log2_gates"] + retry_q
        wu_rows[name] = (q, n, m, target, d_res, tq_res, retry_q, tq_total)
        if not (
            (d_res["a"], d_res["c"]) == exp_dir_ac
            and abs(d_res["log2_gates"] - exp_dir) < 0.001
            and (tq_res["a"], tq_res["c"]) == exp_tq_ac
            and abs(tq_total - exp_tq) < 0.001
        ):
            wu_ok = False

    ip_tq_wu = wu_rows["uov-Ip"][5]
    ip_tq_wu_total = wu_rows["uov-Ip"][7]
    # Overall single-trial WXL solvability threshold below which expected cost returns >= 2^143.
    min_overall_trial_success = 2 ** (ip_tq_wu["log2_gates"] - 143.0)

    # 2. PXL on direct 44x44 and Target-Quotient + TW 43x43 cores.
    pxl_44 = {}
    pxl_43 = {}
    for omega in (2.37, 2.81, 3.0):
        r44 = pxl(256, direct_core, direct_core, omega)
        r44["gate_cost"] = r44["field_operations"] + conversion
        pxl_44[str(omega)] = r44

        r43 = pxl(256, tq_core, tq_core, omega)
        r43["gate_cost"] = r43["field_operations"] + conversion + retry_256
        pxl_43[str(omega)] = r43

    # 3. Two-stage F4 calibration (Table 24, m=10) and evaluation on 44x44 and 43x43 cores.
    cal_m10 = two_stage_f4_ms(10, (2.81,))["2.81"]
    f4_ms_44 = two_stage_f4_ms(direct_core, (2.37, 2.81, 3.0))
    f4_ms_43 = two_stage_f4_ms(tq_core, (2.37, 2.81, 3.0))
    f4_non_ms_44 = {str(om): upper_f4_without_ms(direct_core, 256, om) for om in (2.37, 2.81, 3.0)}
    f4_non_ms_43 = {str(om): upper_f4_without_ms(tq_core, 256, om) for om in (2.37, 2.81, 3.0)}

    checks = {
        "round3_uov_ip_cores_44_and_43": round3_params_ok and direct_core == 44 and tq_core == 43,
        "sakata_takagi_table2_wu_all_4_sets": wu_ok,
        "uov_ip_tq_wu_below_143_and_threshold": (
            abs(retry_256 - 0.005647) < 1e-6
            and abs(ip_tq_wu_total - 142.197) < 0.001
            and ip_tq_wu["cols"] == comb(55, 17)
            and abs(min_overall_trial_success - 0.571) < 0.001
            and ip_tq_wu_total + 7.0 > 143.0
        ),
        "pxl_44_and_43_omega_2.37_2.81_3.0": (
            (pxl_44["2.37"]["guessed"], pxl_44["2.37"]["degree"]) == (6, 15)
            and abs(pxl_44["2.37"]["gate_cost"] - 132.64) < 0.02
            and (pxl_43["2.37"]["guessed"], pxl_43["2.37"]["degree"]) == (6, 15)
            and abs(pxl_43["2.37"]["gate_cost"] - 130.80) < 0.02
            and abs(pxl_43["2.37"]["memory_bits"] - 102.78) < 0.02
            and (pxl_44["2.81"]["guessed"], pxl_44["2.81"]["degree"]) == (5, 17)
            and abs(pxl_44["2.81"]["gate_cost"] - 139.99) < 0.02
            and abs(pxl_44["2.81"]["memory_bits"] - 110.64) < 0.02
            and (pxl_43["2.81"]["guessed"], pxl_43["2.81"]["degree"]) == (5, 16)
            and abs(pxl_43["2.81"]["gate_cost"] - 136.03) < 0.02
            and abs(pxl_43["2.81"]["memory_bits"] - 105.84) < 0.02
            and abs(pxl_44["3.0"]["gate_cost"] - 144.32) < 0.02
            and pxl_44["3.0"]["gate_cost"] > 143.0
            and (pxl_43["3.0"]["guessed"], pxl_43["3.0"]["degree"]) == (5, 16)
            and abs(pxl_43["3.0"]["gate_cost"] - 141.57) < 0.02
            and pxl_43["3.0"]["gate_cost"] < 143.0
        ),
        "f4_table24_m10_exact_calibration": (
            cal_m10["learn_exact"] == 605_470_695 and cal_m10["replay_exact"] == 567_534_491
        ),
        "f4_ms_44_and_43_bounds": (
            abs(f4_ms_44["2.81"]["spec_gates"] - 136.05) < 0.01
            and abs(f4_ms_44["2.81"]["circuit_gates"] - 134.81) < 0.01
            and abs(f4_ms_44["2.81"]["peak_coeff_bits"] - 93.25) < 0.01
            and abs(f4_ms_44["3.0"]["spec_gates"] - 136.14) < 0.01
            and abs(f4_ms_43["2.81"]["spec_gates"] + retry_256 - 133.14) < 0.01
            and abs(f4_ms_43["2.81"]["circuit_gates"] + retry_256 - 131.90) < 0.01
            and abs(f4_ms_43["2.81"]["peak_coeff_bits"] - 91.26) < 0.01
            and abs(f4_ms_43["3.0"]["spec_gates"] + retry_256 - 133.23) < 0.01
            and abs(f4_ms_43["3.0"]["circuit_gates"] + retry_256 - 132.06) < 0.01
        ),
        "f4_without_ms_fallback_above_143_on_44_and_43": (
            f4_non_ms_44["2.81"]["guessed"] == 4
            and abs(f4_non_ms_44["2.81"]["spec_gates"] - 168.96) < 0.01
            and f4_non_ms_43["2.81"]["guessed"] == 3
            and abs(f4_non_ms_43["2.81"]["spec_gates"] + retry_256 - 166.32) < 0.01
            and f4_non_ms_43["2.37"]["spec_gates"] + retry_256 > 143.0
        ),
    }

    print("== 1. Spec RAM WXL (W_U, §4.2) with Target Quotient (ePrint 2026/2247 §6; 2026/3056 Table 2) ==")
    for name, (q, n, m, target, d_res, tq_res, retry_q, tq_tot) in wu_rows.items():
        print(
            f"  {name:7s} ({q:3d},{n:3d},{m:2d}) tgt={target}: "
            f"direct ({d_res['a']},{d_res['c']}) -> 2^{d_res['log2_gates']:.3f} | "
            f"TQ ({tq_res['a']},{tq_res['c']}) k={tq_res['k']},d={tq_res['degree']},"
            f"cols=C({tq_res['rem_n']-tq_res['k']+tq_res['degree']},{tq_res['degree']})=2^{tq_res['log2_cols']:.2f} "
            f"+ {retry_q:.6f} -> 2^{tq_tot:.3f} ({tq_tot - target:+.3f})"
        )
    print(
        f"  uov-Ip TQ+WXL threshold: overall single-trial success < {100*min_overall_trial_success:.1f}% "
        f"(or +7-bit MEM-2D) pushes >= 2^143"
    )

    print("== 2. PXL (ePrint 2021/1609) on uov-Ip direct 44x44 vs. TQ+TW 43x43 (+0.005647-bit retry) ==")
    for omega in ("2.37", "2.81", "3.0"):
        r44, r43 = pxl_44[omega], pxl_43[omega]
        print(
            f"  omega={omega}: 44x44 -> 2^{r44['gate_cost']:.2f} gates (k={r44['guessed']}, D={r44['degree']}, "
            f"mem=2^{r44['memory_bits']:.2f}b) | "
            f"43x43 -> 2^{r43['gate_cost']:.2f} gates ({r43['gate_cost']-143:+.2f}, "
            f"k={r43['guessed']}, D={r43['degree']}, mem=2^{r43['memory_bits']:.2f}b)"
        )

    print("== 3. Two-stage F4 (ePrint 2026/3150) on uov-Ip direct 44x44 vs. TQ+TW 43x43 ==")
    print(
        f"  Table 24 m=10 calibration: learn={cal_m10['learn_exact']:,} fops, "
        f"replay={cal_m10['replay_exact']:,} fops"
    )
    for omega in ("2.37", "2.81", "3.0"):
        r44, r43 = f4_ms_44[omega], f4_ms_43[omega]
        n44, n43 = f4_non_ms_44[omega], f4_non_ms_43[omega]
        print(
            f"  omega={omega} (MS): 44x44 spec=2^{r44['spec_gates']:.2f} (circ=2^{r44['circuit_gates']:.2f}, "
            f"mem=2^{r44['peak_coeff_bits']:.2f}b) -> 43x43 spec=2^{r43['spec_gates']+retry_256:.2f} "
            f"(circ=2^{r43['circuit_gates']+retry_256:.2f}, mem=2^{r43['peak_coeff_bits']:.2f}b) | "
            f"non-MS: 44x44=2^{n44['spec_gates']:.2f} (k={n44['guessed']}) -> "
            f"43x43=2^{n43['spec_gates']+retry_256:.2f} (k={n43['guessed']})"
        )

    print("PASS UOV-2" if all(checks.values()) else f"FAIL UOV-2: {checks}")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
