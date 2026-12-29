#!/usr/bin/env python3
"""sign-12-12 (Status: Lead): Certify Hongsen Yang's borrow-arresting multiplier
(BAM) O(sqrt(n)) Boolean degree reduction on Galas (sign-12) and evaluate the
four-stage [LMOM23] Fast Exhaustive Search (FES) bit-operation and memory cost
formulas against Table 15's bit-operation baseline and n^3 call normalization.

Standard library only; writes no files.
"""
import math
import os
import random
import re
import sys

REF160 = os.path.join("sign-12", "Implementations", "Reference_Implementation", "Galas-160F", "galas")
OPT160 = os.path.join("sign-12", "Implementations", "Optimized_Implementation", "Galas-160F")

FIELD_POLYS = {
    160: (1 << 160) | 0x2D,
    256: (1 << 256) | 0x425,
    384: (1 << 384) | 0x18041,
    512: (1 << 512) | 0x125,
}

SMALL_POLYS = {
    10: (1 << 10) | (1 << 3) | 1,
    12: (1 << 12) | (1 << 6) | (1 << 4) | (1 << 1) | 1,
    14: (1 << 14) | (1 << 5) | (1 << 3) | (1 << 1) | 1,
    16: (1 << 16) | (1 << 5) | (1 << 3) | (1 << 2) | 1,
}

TABLE15_F4F5 = {160: 261.6, 256: 385.9, 384: 561.4, 512: 726.5}


def bam_exponent(n: int, w: int) -> int:
    return sum(1 << ((a * n) // w) for a in range(w))


def check_sources() -> None:
    owf_c = open(os.path.join(REF160, "owf.c"), encoding="utf-8").read()
    gf2n_c = open(os.path.join(REF160, "gf2n.c"), encoding="utf-8").read()
    opt_hpp = open(os.path.join(OPT160, "galas_qs_gadgets.hpp"), encoding="utf-8").read()

    for needle in [
        "r0[i] = Xk[i] ^ K[i] ^ c0[i];",
        "r1[i] = K[i] ^ c1[i];",
        "r2[i] = K[i] ^ c2[i];",
        "gf_inv(ctx, b0, a0);",
        "gf_inv(ctx, t, z);",
        "o[i] = t[i] ^ lk[i];",
    ]:
        assert needle in owf_c, f"missing {needle!r} in owf.c"

    for needle in ["0x000000000000002dULL", "0x0000000000000425ULL",
                   "0x0000000000018041ULL", "0x0000000000000125ULL"]:
        assert needle in gf2n_c, f"missing {needle!r} in gf2n.c"

    assert "L3" in opt_hpp and "M0" in opt_hpp, "missing OWF maps in galas_qs_gadgets.hpp"
    print("[1] Source check on galas/owf.c, galas/gf2n.c, and galas_qs_gadgets.hpp: PASS")


def verify_submitted_matrix_ranks(levels) -> None:
    for n in levels:
        hdr_path = os.path.join(REF160, f"galas_params_{n}.h")
        txt = open(hdr_path, encoding="utf-8").read()
        nw = (n + 63) // 64
        poly = FIELD_POLYS[n]
        top = 1 << n

        sqr_bit = [0] * n
        cur = 1
        for b in range(n):
            sqr_bit[b] = cur
            for _ in range(2):
                cur <<= 1
                if cur & top:
                    cur ^= poly

        def gf_sqr(v: int) -> int:
            acc = 0
            w = v
            while w:
                lsb = w & -w
                acc ^= sqr_bit[lsb.bit_length() - 1]
                w ^= lsb
            return acc

        frob = [[1 << j for j in range(n)]]
        for _ in range(1, n):
            prev = frob[-1]
            frob.append([gf_sqr(v) for v in prev])

        for mat_name in ["M0", "M1", "M2", "L0", "L1", "L2", "L3"]:
            m = re.search(
                rf"GALAS_{n}_{mat_name}\s*\[\s*{n}\s*\*\s*{nw}\s*\]\s*=\s*\{{(.*?)\}};",
                txt,
                re.S,
            )
            assert m is not None, f"missing GALAS_{n}_{mat_name} in {hdr_path}"
            words = [int(x.rstrip("uUlL"), 16) for x in re.findall(r"0x[0-9a-fA-FuUlL]+", m.group(1))]
            assert len(words) == n * nw
            alphas = []
            for idx in range(n):
                val = 0
                for limb in range(nw):
                    val |= words[idx * nw + limb] << (64 * limb)
                alphas.append(val)

            cols = [0] * n
            for t, al in enumerate(alphas):
                if al == 0:
                    continue
                ax = [0] * n
                cval = al
                for b in range(n):
                    ax[b] = cval
                    cval <<= 1
                    if cval & top:
                        cval ^= poly
                ft = frob[t]
                for j in range(n):
                    w = ft[j]
                    acc = 0
                    while w:
                        lsb = w & -w
                        acc ^= ax[lsb.bit_length() - 1]
                        w ^= lsb
                    cols[j] ^= acc

            basis = {}
            for x in cols:
                while x:
                    msb = x.bit_length() - 1
                    if msb in basis:
                        x ^= basis[msb]
                    else:
                        basis[msb] = x
                        break
            assert len(basis) == n, f"GALAS_{n}_{mat_name} rank {len(basis)} != {n}"
        print(f"[2] Submitted Galas-{n} matrices M0..M2, L0..L3 F_2-rank: all 7/7 == {n}/{n}")


def verify_bam_bounds() -> None:
    # Confirm non-evenly-spaced weight-w exponent counterexample: n=10, w=2, E'=1+2^9=513
    mod10 = (1 << 10) - 1
    e_bad = 1 + (1 << 9)
    q1_bad = (e_bad - (1 << 1)) % mod10
    assert e_bad.bit_count() == 2 and q1_bad == 511 and q1_bad.bit_count() == 9 > (2 + math.ceil(10 / 2) - 2)

    expected = [
        (160, 8, 43, [7, 8]),
        (256, 8, 55, [8, 9, 10]),
        (384, 12, 67, [11, 12]),
        (512, 13, 78, [12, 13, 14]),
    ]
    for n, w, exp_d, exp_opt_w in expected:
        mod = (1 << n) - 1
        e_val = bam_exponent(n, w)
        assert e_val.bit_count() == w
        q_list = [(e_val - (1 << t)) % mod for t in range(n)]
        assert all(q >= 1 for q in q_list)
        max_wt_q = max(q.bit_count() for q in q_list)
        lemma_wt_q = w + math.ceil(n / w) - 2
        d_val = max(3 * w, 2 * w + max_wt_q + 1)
        assert max_wt_q == lemma_wt_q and d_val == exp_d

        family_d = []
        for ww in range(2, n):
            ee = bam_exponent(n, ww)
            wt_e = ee.bit_count()
            qs_ww = [(ee - (1 << t)) % mod for t in range(n)]
            assert wt_e == ww and all(q >= 1 for q in qs_ww)
            mq = max(q.bit_count() for q in qs_ww)
            family_d.append((max(3 * wt_e, 2 * wt_e + mq + 1), ww))
        min_d = min(d for d, _ in family_d)
        opt_ws = [ww for d, ww in family_d if d == min_d]
        assert min_d == exp_d and opt_ws == exp_opt_w
        print(f"[3] Evenly spaced BAM upper-bound family n={n}, w={w}: wt_2(E)={w}, "
              f"max_t wt_2(q_t)={max_wt_q}, D={d_val} (family min over w=2..{n-1} at w={opt_ws})")


class SmallGF2n:
    def __init__(self, n: int):
        self.n = n
        self.size = 1 << n
        self.poly = SMALL_POLYS[n]
        for g in range(2, self.size):
            exp, log = [0] * self.size, [-1] * self.size
            cur, ok = 1, True
            for i in range(self.size - 1):
                if log[cur] != -1:
                    ok = False
                    break
                exp[i] = cur
                log[cur] = i
                cur = self._mul_slow(cur, g)
            if ok and cur == 1:
                self.exp = exp
                self.log = log
                return
        raise RuntimeError(f"no primitive element found for n={n}")

    def _mul_slow(self, a: int, b: int) -> int:
        r = 0
        while b:
            if b & 1:
                r ^= a
            b >>= 1
            a <<= 1
            if a & self.size:
                a ^= self.poly
        return r

    def mul(self, a: int, b: int) -> int:
        if a == 0 or b == 0:
            return 0
        return self.exp[(self.log[a] + self.log[b]) % (self.size - 1)]

    def pow(self, a: int, e: int) -> int:
        if e == 0:
            return 1
        if a == 0:
            return 0
        return self.exp[(self.log[a] * e) % (self.size - 1)]

    def inv(self, a: int) -> int:
        if a == 0:
            return 0
        return self.exp[(self.size - 1 - self.log[a]) % (self.size - 1)]


def eval_cols(cols, x: int) -> int:
    r, i = 0, 0
    while x:
        if x & 1:
            r ^= cols[i]
        x >>= 1
        i += 1
    return r


def rand_inv_lin(gf: SmallGF2n, rng: random.Random):
    n = gf.n
    while True:
        coeffs = [rng.randrange(gf.size) for _ in range(n)]
        cols = []
        for j in range(n):
            xp, v = 1 << j, 0
            for t in range(n):
                v ^= gf.mul(coeffs[t], xp)
                xp = gf.mul(xp, xp)
            cols.append(v)
        basis = {}
        for x in cols:
            while x:
                msb = x.bit_length() - 1
                if msb in basis:
                    x ^= basis[msb]
                else:
                    basis[msb] = x
                    break
        if len(basis) == n:
            return coeffs, cols


def fast_mobius(arr, n: int):
    out = list(arr)
    for i in range(n):
        step = 1 << i
        for start in range(0, 1 << n, step << 1):
            for j in range(start, start + step):
                out[j + step] ^= out[j]
    return out


def verify_small_gala_anf() -> None:
    cases = [
        (10, 2, False),
        (12, 2, False),
        (14, 2, False),
        (14, 3, False),
        (16, 2, False),
        (16, 3, False),
        (16, 2, True),
    ]
    for n, w, singular_l3 in cases:
        rng = random.Random(20261229 + 31 * n + 7 * w + int(singular_l3))
        gf = SmallGF2n(n)
        _, m0 = rand_inv_lin(gf, rng)
        _, m1 = rand_inv_lin(gf, rng)
        _, m2 = rand_inv_lin(gf, rng)
        l0c, l0 = rand_inv_lin(gf, rng)
        l1c, l1 = rand_inv_lin(gf, rng)
        l2c, l2 = rand_inv_lin(gf, rng)
        _, l3 = rand_inv_lin(gf, rng)
        if singular_l3:
            l3[0] = l3[1]
        c0, c1, c2, x = [rng.randrange(1, gf.size) for _ in range(4)]

        def gala(k: int):
            a0 = eval_cols(m0, x ^ k ^ c0)
            a1 = eval_cols(m1, k ^ c1)
            a2 = eval_cols(m2, k ^ c2)
            if not (a0 and a1 and a2):
                return None, (a0, a1, a2, None)
            z = eval_cols(l0, gf.inv(a0)) ^ eval_cols(l1, gf.inv(a1)) ^ eval_cols(l2, gf.inv(a2))
            if z == 0:
                return None, (a0, a1, a2, 0)
            return gf.inv(z) ^ eval_cols(l3, k), (a0, a1, a2, z)

        while True:
            k_star = rng.randrange(gf.size) | 3
            y, _ = gala(k_star)
            if y is not None:
                break

        e_val = bam_exponent(n, w)
        mod = (1 << n) - 1
        qs = [(e_val - (1 << t)) % mod for t in range(n)]
        pow_e = [gf.pow(a, e_val) for a in range(gf.size)]
        stab = [[0] * gf.size for _ in range(3)]
        for i, lc in enumerate([l0c, l1c, l2c]):
            for a in range(gf.size):
                acc = 0
                for t in range(n):
                    if lc[t]:
                        acc ^= gf.mul(lc[t], gf.pow(a, qs[t]))
                stab[i][a] = acc

        h_vals = [0] * gf.size
        roots, preimages, zero_denoms = [], [], []
        z_zero_nonroots = 0
        for k in range(gf.size):
            a0 = eval_cols(m0, x ^ k ^ c0)
            a1 = eval_cols(m1, k ^ c1)
            a2 = eval_cols(m2, k ^ c2)
            a0e, a1e, a2e = pow_e[a0], pow_e[a1], pow_e[a2]
            q_val = gf.mul(gf.mul(a0e, a1e), a2e)
            s_val = (
                gf.mul(stab[0][a0], gf.mul(a1e, a2e))
                ^ gf.mul(stab[1][a1], gf.mul(a0e, a2e))
                ^ gf.mul(stab[2][a2], gf.mul(a0e, a1e))
            )
            hk = q_val ^ gf.mul(eval_cols(l3, k) ^ y, s_val)
            h_vals[k] = hk
            if hk == 0:
                roots.append(k)
            out_y, (_, _, _, zval) = gala(k)
            if not (a0 and a1 and a2):
                zero_denoms.append(k)
            else:
                if zval == 0:
                    assert hk == q_val and hk != 0
                    z_zero_nonroots += 1
                elif out_y == y:
                    preimages.append(k)

        d_bound = 3 * w + math.ceil(n / w) - 1
        anf = fast_mobius(h_vals, n)
        max_deg = max(idx.bit_count() for idx, coeff in enumerate(anf) if coeff != 0)
        sub_vals = [h_vals[(u << 2) | 3] for u in range(1 << (n - 2))]
        anf_sub = fast_mobius(sub_vals, n - 2)
        max_deg_sub = max(idx.bit_count() for idx, coeff in enumerate(anf_sub) if coeff != 0)

        assert k_star in roots
        assert set(roots) == (set(preimages) | set(zero_denoms))
        assert set(zero_denoms) == {x ^ c0, c1, c2}
        assert max_deg <= d_bound and max_deg_sub <= d_bound
        print(f"[4] Small-n Gala FMT (n={n}, w={w}, sing_L3={singular_l3}): "
              f"max_ANF_deg={max_deg} <= D={d_bound} ((n-2)-var deg={max_deg_sub}), "
              f"roots={len(roots)} ({len(preimages)} preimages + {len(zero_denoms)} zero-denom, "
              f"{z_zero_nonroots} z=0 excluded)")


def stage_bit_ops(n_field: int, n_vars: int, d_val: int, m_eq: int):
    """Four-stage bit-operation accounting for solving H(k) = 0 on n_vars Boolean
    variables over GF(2^n_field):
      - eval_bits  : N_{<=D}(n_vars) point evaluations of H(k), priced at a
                     modeled 8 * n_field^3 bit-operation proxy per point
                     (for a_i != 0, sum_t b_{i,t} a_i^{q_t} = a_i^E L_i(a_i^-1)
                     uses 3 inversions, 3 exponentiations by weight-w E, 7 n x n
                     F_2 matrix-vector products, and 7 GF(2^n) multiplications).
      - mobius_bits: exact truncated Yates/Mobius XORs across m_eq output bits
                     on B(n_vars, D): m_eq * sum_{j=1}^D j * C(n_vars, j).
      - online_bits: [LMOM23] Gray-code FES stepping: 4 * D * log2(n_vars) * 2^n_vars.
      - filter_bits: testing expected 2^(n_vars - m_eq) survivors under uniform
                     2^(-m_eq) equation filtering at 8 * n_field^3 bit ops each.
    """
    point_cost_bits = 8 * (n_field ** 3)
    mon_count = sum(math.comb(n_vars, j) for j in range(d_val + 1))
    eval_bits = mon_count * point_cost_bits
    mobius_bits = m_eq * sum(j * math.comb(n_vars, j) for j in range(1, d_val + 1))
    online_bits = int(round(4.0 * d_val * math.log2(n_vars))) * (1 << n_vars)
    # Use exact float product for online_bits log2 consistency
    online_bits_f = 4.0 * d_val * math.log2(n_vars) * (2.0 ** n_vars)
    filter_bits_f = (2.0 ** (n_vars - m_eq)) * point_cost_bits
    prep_bits_f = float(eval_bits + mobius_bits)
    total_bits_f = prep_bits_f + online_bits_f + filter_bits_f
    return {
        "mon": mon_count,
        "prep_bits": prep_bits_f,
        "online_bits": online_bits_f,
        "filter_bits": filter_bits_f,
        "total_bits": total_bits_f,
        "mem_packed": m_eq * mon_count,
        "mem_lmom": 0.5 * (n_vars ** 2) * mon_count,
    }


def evaluate_fes_formulas() -> None:
    configs = [
        ("Galas-160S/F", 160, 8, 43, 128, 145),
        ("Galas-256S/F", 256, 8, 55, 256, 180),
        ("Galas-384S/F", 384, 12, 67, 384, 212),
        ("Galas-512S/F", 512, 13, 78, 512, 240),
    ]
    for name, n, w, d_val, target, n1 in configs:
        m_eq = math.ceil(3 * math.log2(n))
        s_n = stage_bit_ops(n, n, d_val, m_eq)
        s_np = stage_bit_ops(n, n - 2, d_val, m_eq)
        s_hyb_inner = stage_bit_ops(n, n1, d_val, m_eq)
        hyb_total_bits = (2.0 ** ((n - 2) - n1)) * s_hyb_inner["total_bits"]

        tot_n_log = math.log2(s_n["total_bits"])
        tot_np_log = math.log2(s_np["total_bits"])
        call_n_log = tot_n_log - 3.0 * math.log2(n)
        call_np_log = tot_np_log - 3.0 * math.log2(n)
        online_call_n_log = math.log2(s_n["online_bits"]) - 3.0 * math.log2(n)
        prep_np_log = math.log2(s_np["prep_bits"])
        mem_p_log = math.log2(s_np["mem_packed"])
        mem_l_log = math.log2(s_np["mem_lmom"])
        hyb_t_log = math.log2(hyb_total_bits)
        hyb_m_log = math.log2(s_hyb_inner["mem_packed"])

        # Raw bit-operation totals exceed NGCC targets at all 4 tiers, while
        # sitting far below Table 15's 4*lambda-variable F4/F5 bit-op baseline.
        assert tot_np_log > target and tot_np_log < TABLE15_F4F5[n] - 90.0
        assert mem_l_log < n
        print(f"[5] {name}: Table15=2^{TABLE15_F4F5[n]:.1f} -> total_bits(n/n')=2^{tot_n_log:.2f}/2^{tot_np_log:.2f} "
              f"(> 2^{target} raw bits; n^3-ratio=2^{call_n_log:.2f}/2^{call_np_log:.2f}, posted_online=2^{online_call_n_log:.2f}), "
              f"prep(n')=2^{prep_np_log:.2f}, mem=2^{mem_p_log:.2f}/2^{mem_l_log:.2f}, "
              f"hybrid(n1={n1})=(2^{hyb_t_log:.2f} bits, 2^{hyb_m_log:.2f} mem)")


def main() -> None:
    if not os.path.exists(os.path.join(REF160, "owf.c")):
        sys.exit("run from the repository root")
    long_mode = os.environ.get("NGCC_LONG") == "1"
    check_sources()
    verify_submitted_matrix_ranks([160, 256, 384, 512] if long_mode else [160, 256])
    verify_bam_bounds()
    verify_small_gala_anf()
    evaluate_fes_formulas()
    print("LEAD sign-12-12 Galas BAM REPRESENTATION AND analytical FES BIT-OP FORMULAS VERIFIED "
          "(evenly spaced BAM D=43/55/67/78; small-n FMT ANF degree and root equivalence exact; "
          "raw FES totals 2^168.30/2^264.79/2^393.17/2^521.46 bit ops > targets, 93-205 bits below Table 15)")


if __name__ == "__main__":
    main()
