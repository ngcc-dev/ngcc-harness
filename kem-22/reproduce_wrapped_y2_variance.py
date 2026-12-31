#!/usr/bin/env python3
"""Standalone reproducibility witness for kem-22-6 (GH #550, Medium / Confirmed / Design):
Appendix A.2 radical-ring (y + 2) variance underestimate (1,715 vs 840 = 49/24 = 2.0417x
per wrapped product, row variance 560*k + 2870*i vs 560*k + 1120*i) across Mithril-256
and Mithril-512, with Mithril-128 (0 wraps) as clean control.

Uses Python 3 standard library + gcc only (zero external Python dependencies) and builds
exclusively inside a temporary directory cleaned up on exit.
"""
from __future__ import annotations

import decimal
import math
import os
import shutil
import subprocess
import sys
import tempfile
from fractions import Fraction
from pathlib import Path

ID = "kem-22-6"

C_PROBE = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#ifdef _OPENMP
#include <omp.h>
#endif
#include "pke.h"
#include "parameters.h"
#include "ring.h"
#include "packing.h"
#include "uniform.h"

static inline uint64_t splitmix64(uint64_t *state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static inline int32_t center_p(uint16_t x) {
    int32_t v = (int32_t)(x & (RRLWR_PKE_P - 1));
    if (v >= RRLWR_PKE_P / 2) v -= RRLWR_PKE_P;
    return v;
}

int main(void) {
    const int trials = 1600;
    double sum_v[RRLWR_PKE_ELL] = {0};
    double sum_sq[RRLWR_PKE_ELL] = {0};
    long exceed_500[RRLWR_PKE_ELL] = {0};

    #pragma omp parallel
    {
        double l_v[RRLWR_PKE_ELL] = {0};
        double l_sq[RRLWR_PKE_ELL] = {0};
        long l_ex[RRLWR_PKE_ELL] = {0};

        #pragma omp for schedule(static)
        for (int t = 0; t < trials; t++) {
            uint64_t st = 0x243f6a8885a308d3ULL ^ ((uint64_t)(t + 1) * 0x9e3779b97f4a7c15ULL);
            uint8_t pk[RRLWR_PKE_PK_LEN], sk[RRLWR_PKE_SK_LEN];
            uint8_t seedA[RRLWR_PKE_SEED_A_LEN], seedS[RRLWR_SEED_S_LEN], seedSp[RRLWR_SEED_S_LEN];
            ring_element_Awin a, bw, bpw;
            ring_element s, sp, bp;
            poly vp[RRLWR_PKE_ELL], v[RRLWR_PKE_ELL];

            for (size_t i = 0; i < sizeof(seedA); i++) seedA[i] = (uint8_t)(splitmix64(&st) >> 24);
            for (size_t i = 0; i < sizeof(seedS); i++) seedS[i] = (uint8_t)(splitmix64(&st) >> 24);
            for (size_t i = 0; i < sizeof(seedSp); i++) seedSp[i] = (uint8_t)(splitmix64(&st) >> 24);

            pke_keygen(pk, sk, seedA, seedS);
            ring_uniform_Awin(&a, RRLWR_PKE_LOGQ, seedA, RRLWR_PKE_SEED_A_LEN);
            ring_uniform(&sp, RRLWR_PKE_LOG_ETA + 1, seedSp, RRLWR_SEED_S_LEN);
            ring_mul_Awin_round_p(bp.x, &a, &sp, RRLWR_K);
            ring_unpack_Awin(&bw, pk + RRLWR_PKE_SEED_A_LEN, RRLWR_PKE_LOGP);
            ring_mul_Awin(vp, &bw, &sp, RRLWR_PKE_ELL);

            ring_unpack(&s, sk, RRLWR_PKE_LOG_ETA + 1);
            ring_to_Awin(&bpw, &bp);
            ring_mul_Awin(v, &bpw, &s, RRLWR_PKE_ELL);

            for (int out = 0; out < RRLWR_PKE_ELL; out++) {
                int i = RRLWR_PKE_ELL - 1 - out; /* i=0 -> row k-1 (0 wraps) */
                for (int j = 0; j < RRLWR_N; j++) {
                    int32_t d = center_p((uint16_t)(vp[out].coeffs[j] - v[out].coeffs[j])) * 4;
                    double fd = (double)d;
                    l_v[i] += fd;
                    l_sq[i] += fd * fd;
                    if (d > 500 || d < -500) l_ex[i]++;
                }
            }
        }

        #pragma omp critical
        {
            for (int i = 0; i < RRLWR_PKE_ELL; i++) {
                sum_v[i] += l_v[i];
                sum_sq[i] += l_sq[i];
                exceed_500[i] += l_ex[i];
            }
        }
    }

    double cnt = (double)trials * RRLWR_N;
    for (int i = 0; i < RRLWR_PKE_ELL; i++) {
        double mean = sum_v[i] / cnt;
        double var = sum_sq[i] / cnt - mean * mean;
        printf("ROW %d %d %d %.4f %.4f %ld %ld\n",
               RRLWR_SECURITY_LEVEL, i, RRLWR_K - 1 - i,
               mean, var, exceed_500[i], (long)trials * RRLWR_N);
    }
    return 0;
}
"""


def exact_symbolic_variances(n: int = 128) -> tuple[Fraction, Fraction, Fraction]:
    vals = [Fraction(-2), Fraction(-1), Fraction(0), Fraction(1)]
    # Exact enumeration over U({-2, -1, 0, 1})^2 and U({-2, -1, 0, 1})^3
    e_se = sum(s * e for s in vals for e in vals) / 16
    e_se2 = sum((s * e) ** 2 for s in vals for e in vals) / 16
    var_se = e_se2 - e_se * e_se  # 35/16

    e_shared = sum((s * e1) * (s * e2) for s in vals for e1 in vals for e2 in vals) / 64
    cov_shared = e_shared - e_se * e_se  # 5/16

    assert var_se == Fraction(35, 16)
    assert cov_shared == Fraction(5, 16)

    def coeff_terms(j: int) -> dict[tuple[int, int], int]:
        return {(t, (j - t) % n): (1 if t <= j else -1) for t in range(n)}

    def cov_polys(d1: dict[tuple[int, int], int], d2: dict[tuple[int, int], int]) -> Fraction:
        c = Fraction(0)
        for (t1, u1), s1 in d1.items():
            for (t2, u2), s2 in d2.items():
                if t1 == t2 and u1 == u2:
                    c += s1 * s2 * var_se
                elif t1 == t2 or u1 == u2:
                    c += s1 * s2 * cov_shared
        return c

    d0 = coeff_terms(0)
    d1 = coeff_terms(1)
    dn1 = coeff_terms(n - 1)
    v_dir = cov_polys(d0, d0)
    cov_adj = cov_polys(d1, d0)
    cov_wrap0 = cov_polys(d0, dn1)
    assert v_dir == Fraction(35, 16) * n == Fraction(280)
    assert cov_adj == Fraction(5, 8) * (n - 2) == Fraction(315, 4)
    assert -cov_wrap0 == cov_adj

    # Check all j in 0..n-1 have identical wrapped variance 5*v_dir + 4*cov_adj = 1,715
    for j in (0, 1, 63, n - 1):
        dj = coeff_terms(j)
        if j == 0:
            vw = 4 * cov_polys(dj, dj) + cov_polys(dn1, dn1) - 4 * cov_polys(dj, dn1)
        else:
            dm = coeff_terms(j - 1)
            vw = 4 * cov_polys(dj, dj) + cov_polys(dm, dm) + 4 * cov_polys(dj, dm)
        assert vw == Fraction(1715)

    return v_dir, cov_adj, Fraction(1715)


def build_mod_switch_err(q: int, rq: int) -> dict[int, float]:
    dist: dict[int, float] = {}
    for x in range(-q // 2, q // 2):
        y = int(math.floor(1.0 * rq * x / q + rq / (2 * q)) % rq)
        if y >= rq // 2:
            y -= rq
        z = int(math.floor(1.0 * q * y / rq + q / (2 * rq)) % q)
        if z >= q // 2:
            z -= q
        d = (x - z) % q
        if d >= q // 2:
            d -= q
        dist[d] = dist.get(d, 0.0) + 1.0 / q
    return dist


def centered_dfr_log2(k: int, ell: int, T: int, v_dir_diff: float, v_wrp_diff: float) -> float:
    decimal.getcontext().prec = 260
    q, n = 8192, 128
    e2 = build_mod_switch_err(q, T)
    prob_succ = decimal.Decimal(1)
    for i in range(ell):
        var_i = (k - i) * v_dir_diff + i * v_wrp_diff
        inv = 1.0 / (math.sqrt(var_i) * math.sqrt(2.0))
        pi = sum(
            pd * 0.5 * (math.erfc((q // 4 - d) * inv) + math.erfc((q // 4 + d) * inv))
            for d, pd in e2.items()
        )
        prob_succ *= (decimal.Decimal(1) - decimal.Decimal(str(pi))) ** n
    return float((decimal.Decimal(1) - prob_succ).ln() / decimal.Decimal(2).ln())


def main() -> int:
    if shutil.which("gcc") is None:
        print(f"SKIP {ID}: gcc unavailable")
        return 77

    root = Path(__file__).resolve().parent.parent
    impl = root / "kem-22" / "Implementations"
    ref_base = impl / "Reference_Implementation"
    if not ref_base.is_dir():
        print(f"NOT CONFIRMED {ID}: missing {ref_base}", file=sys.stderr)
        return 1

    # 1. Source verification across all 9 Mithril trees + optional spec check
    for lv in ("128", "256", "512"):
        rc = (impl / "Reference_Implementation" / f"Mithril-{lv}" / "arith" / "ring.c").read_text(encoding="utf-8")
        assert "poly_mul_x_plus_2" in rc and "-f->coeffs[RRLWR_N - 1]" in rc and "2 * f->coeffs[i] + xterm" in rc
        for fam in ("Optimized_Implementation", "Additional_Implementation"):
            oc = (impl / fam / f"Mithril-{lv}" / "arith" / "ring.c").read_text(encoding="utf-8")
            assert "compute_yp2" in oc

    spec_md = root / "kem-22" / "kem-22-spec.md"
    if spec_md.is_file():
        st = spec_md.read_text(encoding="utf-8", errors="replace")
        assert "se2 = iter_law_convolution(se, (k+2*i)*n)" in st

    # 2. Exact symbolic / enumerated variance check
    v_dir, cov_adj, v_wrp = exact_symbolic_variances(128)
    ratio = v_wrp / (3 * v_dir)
    assert ratio == Fraction(49, 24)
    print(f"[1/3] Exact radical-ring variance verified: Var(p_j)={float(v_dir):.1f}, Cov(p_j,p_{{j-1}})={float(cov_adj):.2f}, "
          f"Var((y+2)p_j)={float(v_wrp):.1f} vs A.2 840.0 (ratio={ratio} = {float(ratio):.4f}x)")

    # 3. Compile & run C Monte Carlo probe against unmodified Reference Mithril-{128,256,512}
    configs = [
        (128, 5, 1, 8, -603),
        (256, 9, 2, 8, -280),
        (512, 17, 4, 256, -230),
    ]
    emp_rows: dict[tuple[int, int], tuple[int, float, float, int, int]] = {}
    with tempfile.TemporaryDirectory(prefix="ngcc_kem22_6_") as td:
        probe_c = Path(td) / "probe.c"
        probe_c.write_text(C_PROBE, encoding="utf-8")
        omp_Check = subprocess.run(
            ["gcc", "-fopenmp", "-x", "c", "-", "-o", os.path.join(td, "omp_chk")],
            input="int main(void){return 0;}\n",
            text=True,
            capture_output=True,
        )
        omp_args = ["-fopenmp"] if omp_Check.returncode == 0 else []

        for lv, k, ell, T, _ in configs:
            inst = ref_base / f"Mithril-{lv}"
            exe = Path(td) / f"probe_{lv}"
            cmd = [
                "gcc", "-O2", *omp_args, f"-DRRLWR_SECURITY_LEVEL={lv}",
                f"-I{inst}", f"-I{inst / 'utils'}", f"-I{inst / 'arith'}",
                str(inst / "arith" / "poly.c"),
                str(inst / "arith" / "ring.c"),
                str(inst / "arith" / "packing.c"),
                str(inst / "arith" / "uniform.c"),
                str(inst / "pke.c"),
                str(inst / "utils" / "auxfunc.c"),
                str(inst / "utils" / "drng.c"),
                str(probe_c), "-o", str(exe),
            ]
            subprocess.run(cmd, check=True)
            out = subprocess.check_output([str(exe)], text=True)
            for line in out.strip().splitlines():
                p = line.split()
                if p[0] == "ROW":
                    lv_i, i, deg = int(p[1]), int(p[2]), int(p[3])
                    mean, var = float(p[4]), float(p[5])
                    exc, cnt = int(p[6]), int(p[7])
                    emp_rows[(lv_i, i)] = (deg, mean, var, exc, cnt)
                    ex_v = 560.0 * k + 2870.0 * i
                    a2_v = 560.0 * k + 1120.0 * i
                    print(f"  Mithril-{lv_i} i={i} (x^{deg:2d}, {i} wraps): emp_Var={var:7.1f} "
                          f"exact={ex_v:7.1f} A.2={a2_v:7.1f} emp/A.2={var/a2_v:.3f} |d|>500={exc}")

    assert abs(emp_rows[(128, 0)][2] / 2800.0 - 1.0) < 0.03
    assert abs(emp_rows[(256, 0)][2] / 5040.0 - 1.0) < 0.03
    assert abs(emp_rows[(512, 0)][2] / 9520.0 - 1.0) < 0.03
    assert abs(emp_rows[(256, 1)][2] / 7910.0 - 1.0) < 0.03 and emp_rows[(256, 1)][2] / 6160.0 > 1.24
    assert abs(emp_rows[(512, 3)][2] / 18130.0 - 1.0) < 0.03 and emp_rows[(512, 3)][2] / 12880.0 > 1.35
    assert emp_rows[(512, 3)][3] >= 20
    print("[2/3] Live Reference C variance & tail exceedance checks PASS")

    # 4. Centered (-126 repaired) DFR bound comparison + shipped (+126) row-7 failure concentration
    dfr_128_ex = centered_dfr_log2(5, 1, 8, 560.0, 3430.0)
    dfr_256_a2 = centered_dfr_log2(9, 2, 8, 560.0, 1680.0)
    dfr_256_ex = centered_dfr_log2(9, 2, 8, 560.0, 3430.0)
    dfr_512_a2 = centered_dfr_log2(17, 4, 256, 560.0, 1680.0)
    dfr_512_ex = centered_dfr_log2(17, 4, 256, 560.0, 3430.0)

    # Shipped (+126) Mithril-256 failure share in wrapped row a=7 (i=1, Var=7910) vs unwrapped row a=8 (i=0, Var=5040)
    p_r8 = sum(0.5 * math.erfc(4.0 * (512 - 124 - r) / math.sqrt(2.0 * 5040.0)) for r in range(256)) / 256.0
    p_r7 = sum(0.5 * math.erfc(4.0 * (512 - 124 - r) / math.sqrt(2.0 * 7910.0)) for r in range(256)) / 256.0
    r7_share = p_r7 / (p_r7 + p_r8)

    print(f"  Centered DFR (log2): Mithril-128={dfr_128_ex:.2f} (claim -603); "
          f"Mithril-256={dfr_256_ex:.2f} vs A.2 {dfr_256_a2:.2f} (claim -280, +{dfr_256_ex - (-280):.2f}b); "
          f"Mithril-512={dfr_512_ex:.2f} vs A.2 {dfr_512_a2:.2f} (claim -230, +{dfr_512_ex - (-230):.2f}b)")
    print(f"  Shipped (+126) Mithril-256 row-7 failure share: {100.0 * r7_share:.2f}% (>98%)")
    assert -220.5 < dfr_256_ex < -220.0
    assert -163.7 < dfr_512_ex < -163.1
    assert r7_share > 0.98
    print("[3/3] Centered DFR degradation (+59.8 / +66.6 bits) and shipped row-7 concentration PASS")

    print(f"CONFIRMED {ID}: wrapped (y+2) variance is 1715 vs Appendix A.2's 840 (49/24 = 2.0417x), "
          f"degrading centered Mithril-256/512 DFR bounds from 2^-280/2^-230 to 2^{dfr_256_ex:.1f}/2^{dfr_512_ex:.1f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
