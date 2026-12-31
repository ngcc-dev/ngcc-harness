#!/usr/bin/env python3
"""kem-27-5 (Status: Proof gap, Severity: High): NTRE's Theorem 3.3 QROM
IND-CCA2 proof for FOAC'[PKE', F, H] swaps E_F and max_{r in M_2} in Game G_3,
making the union-bound-repaired bound vacuous (>= 32 > 1) at q_H = 1 on
NTRE-256 and NTRE-512 (and 2^-26.96 > 2^-80 at q_H = 2^80 on NTRE-128), while
even Theorem 3.3's unproven printed 16(q_H + 1)*sqrt(delta_ac) term misses
NGCC's quantum targets on NTRE-256 and NTRE-512 within 2^64..2^80 queries.

Pure Python 3 standard library only; writes no files.
"""
from __future__ import annotations

import itertools
import math
import os
import re
import sys
from pathlib import Path

ID = "kem-27-5"
HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("NGCC_ROOT", str(HERE.parent))).resolve()
CAND = ROOT / "kem-27"
IMPL = CAND / "Implementations"
OTHERS = CAND / "Others"
SPEC_MD = CAND / "kem-27-spec.md"

# (name, n, q, table1_dfr_log2, spec_q_claim, ngcc_q_target)
SETS = (
    ("NTRE-128", 648, 2593, -549, 118, 80),
    ("NTRE-256", 1296, 2917, -370, 259, 128),
    ("NTRE-512", 2304, 3457, -298, 513, 256),
)


def fail(msg: str) -> None:
    print(f"NOT CONFIRMED {ID}: {msg}", file=sys.stderr)
    raise SystemExit(1)


def audit_sources() -> None:
    if not IMPL.is_dir():
        fail(f"missing {IMPL}")

    param_files: list[Path] = []
    kem_files: list[Path] = []
    for kind in ("Reference", "Optimized"):
        for name, n_exp, q_exp, *_ in SETS:
            tdir = IMPL / f"{kind}_Implementation" / name
            p_path = (tdir / "src" / "params.h") if (tdir / "src" / "params.h").is_file() else (tdir / "params.h")
            k_path = tdir / "KEM_AlgorithmInstance.c"
            if not p_path.is_file() or not k_path.is_file():
                fail(f"missing {p_path} or {k_path}")
            param_files.append((name, n_exp, q_exp, p_path))
            kem_files.append(k_path)

    if OTHERS.is_dir():
        other_params = sorted(OTHERS.rglob("params.h"))
        other_kems = sorted(OTHERS.rglob("KEM_AlgorithmInstance.c"))
        if len(other_params) != 6 or len(other_kems) != 6:
            fail(f"expected 6 Others/ params.h and KEM_AlgorithmInstance.c files, got {len(other_params)}, {len(other_kems)}")
        exp_by_name = {nm: (n_e, q_e) for nm, n_e, q_e, *_ in SETS}
        for p_path in other_params:
            nm = next((k for k in exp_by_name if k in str(p_path)), None)
            if nm is None:
                fail(f"unrecognized tree {p_path}")
            param_files.append((nm, exp_by_name[nm][0], exp_by_name[nm][1], p_path))
        kem_files.extend(other_kems)

    for name, n_exp, q_exp, p_path in param_files:
        txt = p_path.read_text(encoding="utf-8", errors="replace")
        m_n = re.search(r"#define\s+NTRE_N\s+(\d+)", txt)
        m_q = re.search(r"#define\s+NTRE_Q\s+(\d+)", txt)
        if not m_n or not m_q or int(m_n.group(1)) != n_exp or int(m_q.group(1)) != q_exp:
            fail(f"parameter mismatch in {p_path}")
        if "NTRE_M1BYTES" not in txt or "NTRE_M2BYTES" not in txt:
            fail(f"missing NTRE_M1BYTES/NTRE_M2BYTES in {p_path}")

    for k_path in kem_files:
        k_txt = k_path.read_text(encoding="utf-8", errors="replace")
        for needle in ("r[i] = (uint8_t)(m2[i] ^ mask[i]);", "ct_diff(m1, m1_check, NTRE_M1BYTES)"):
            if needle not in k_txt:
                fail(f"{k_path} missing FOAC' decapsulation step `{needle}`")

    print(f"[1] Source audit: verified FOAC' structure and NTRE-(128/256/512) params across {len(param_files)} trees")

    if SPEC_MD.is_file():
        md = SPEC_MD.read_text(encoding="utf-8")
        for needle in (
            r"16(q_H + 1)\sqrt{\delta_{ac}}",
            r"\max_r \lvert\Theta_r\rvert/\lvert\mathcal{M}_1 \times \mathcal{R}\rvert",
        ):
            if needle not in md:
                fail(f"kem-27-spec.md missing expected Theorem 3.3 / Game G_3 expression `{needle}`")
        print("[2] Specification check (kem-27-spec.md): verified Theorem 3.3 bound and Game G_3 E_F[max_r] swap")
    else:
        print("[2] Specification check: kem-27-spec.md not present in this checkout (C sources verified directly)")


def verify_counterexamples() -> None:
    # 1. Extreme toy oracle counterexample: |M_1| = 1, |M_2| = 243, fail iff m_2 == 0 => delta = 1/243.
    # For EVERY F : M_1 -> M_2, choosing r = F(0) gives r ^ F(0) = 0 => X_r = 1, so E_F[max_r X_r] = 1,
    # whereas max_r E_F[X_r] = 1/243 = delta.
    m2_toy = 243
    delta_toy = 1.0 / m2_toy
    e_max_toy = sum(1.0 for _f0 in range(m2_toy)) / m2_toy
    max_e_toy = max(sum(1.0 if (r ^ f0) == 0 else 0.0 for f0 in range(m2_toy)) / m2_toy for r in range(m2_toy))
    if abs(e_max_toy - 1.0) > 1e-15 or abs(max_e_toy - delta_toy) > 1e-15:
        fail("toy |M_1|=1, |M_2|=243 counterexample arithmetic failed")

    # 2. Exact full enumeration over all |M_2|^|M_1| = 8^4 = 4,096 functions F:
    m1, m2 = 4, 8
    delta = 1.0 / m2
    total = 0
    sum_r0 = 0.0
    sum_sq_r0 = 0.0
    sum_max = 0.0
    sum_sq_max = 0.0
    for f_vals in itertools.product(range(m2), repeat=m1):
        cnts = [0] * m2
        for y in f_vals:
            cnts[y] += 1
        x0 = cnts[0] / m1
        xm = max(cnts) / m1
        sum_r0 += x0
        sum_sq_r0 += math.sqrt(x0)
        sum_max += xm
        sum_sq_max += math.sqrt(xm)
        total += 1
    e_r0 = sum_r0 / total
    e_sq_r0 = sum_sq_r0 / total
    e_max = sum_max / total
    e_sq_max = sum_sq_max / total
    if abs(e_r0 - delta) > 1e-12 or e_sq_r0 > math.sqrt(delta) + 1e-12:
        fail("clean fixed-r control failed")
    if e_max < 3.0 * delta or e_sq_max < 1.7 * math.sqrt(delta):
        fail("enumerated |M_1|=4, |M_2|=8 counterexample did not violate Game G_3 claim")

    print(
        f"[3] Game G_3 E_F[max_r] counterexamples: "
        f"toy (|M_1|=1, |M_2|=243) gives E_F[max_r X_r]={e_max_toy:.5f} vs max_r E_F[X_r]={max_e_toy:.5f} (243x); "
        f"full enum (|M_1|=4, |M_2|=8, 4096 F) gives E[max X_r]={e_max:.5f} ({e_max / delta:.3f}x delta), "
        f"E[sqrt(max X_r)]={e_sq_max:.5f} ({e_sq_max / math.sqrt(delta):.3f}x sqrt(delta)) "
        f"[CTRL fixed r=0: E[X_0]={e_r0:.5f}==delta, E[sqrt(X_0)]={e_sq_r0:.5f}<=sqrt(delta)]"
    )


def exact_lemma21_dfr_log2(n: int, q: int) -> float:
    """Exact discrete convolution of Lemma 2.1 single-coefficient PMF
    {-3: 1/128, -2: 4/128, -1: 23/128, 0: 72/128, +1: 23/128, +2: 4/128, +3: 1/128}.
    Note: 2^-550 >> 2^-1022 (IEEE-754 float64 normal minimum), so float64
    has zero underflow across all three NTRE parameter sets.
    """
    ker = [1.0 / 128.0, 4.0 / 128.0, 23.0 / 128.0, 72.0 / 128.0, 23.0 / 128.0, 4.0 / 128.0, 1.0 / 128.0]
    eps = 1e-190

    def conv_trim(a: list[float], lo_a: int, b: list[float], lo_b: int) -> tuple[list[float], int]:
        out = [0.0] * (len(a) + len(b) - 1)
        for i, va in enumerate(a):
            if va <= eps:
                continue
            for j, vb in enumerate(b):
                out[i + j] += va * vb
        lo = lo_a + lo_b
        first = next((i for i, v in enumerate(out) if v > eps), 0)
        last = next((len(out) - 1 - i for i, v in enumerate(reversed(out)) if v > eps), len(out) - 1)
        return out[first : last + 1], lo + first

    res, rlo = [1.0], 0
    base, blo = ker, -3
    exp = n
    while exp > 0:
        if exp & 1:
            res, rlo = conv_trim(res, rlo, base, blo)
        exp >>= 1
        if exp > 0:
            base, blo = conv_trim(base, blo, base, blo)
    thr = math.ceil((q - 2) / 4.0)
    idx = max(0, thr - rlo)
    tail = sum(res[idx:]) if idx < len(res) else 0.0
    return math.log2(2.0 * n * tail)


def verify_ntre_bounds() -> None:
    print("[4] Theorem 3.3 QROM Game G_3 bounds across submitted NTRE parameter sets:")
    for name, n, q, tab1_dfr, spec_q, ngcc_q in SETS:
        m1_bits = 8 * (n // 16)
        m2_bits = 8 * ((n + 15) // 16)
        dfr_exact = exact_lemma21_dfr_log2(n, q)
        if abs(dfr_exact - tab1_dfr) > 1.0:
            fail(f"{name}: Lemma 2.1 exact log2(delta)={dfr_exact:.2f} disagrees with Table 1 {tab1_dfr}")

        # 1. Repaired Game G_3 term via valid union bound min(1, |M_2| * delta)
        ub_log2 = min(0.0, m2_bits + dfr_exact)
        repaired_q1 = math.log2(32.0) + 0.5 * ub_log2
        repaired_q64 = 4.0 + math.log2((1 << 64) + 1) + 0.5 * ub_log2
        repaired_q80 = 4.0 + math.log2((1 << 80) + 1) + 0.5 * ub_log2

        # 2. Unproven printed Theorem 3.3 term 16(q_H + 1)*sqrt(delta_ac)
        printed_q1 = math.log2(32.0) + 0.5 * tab1_dfr
        printed_q64 = 4.0 + 64.0 + 0.5 * tab1_dfr
        printed_q80 = 4.0 + 80.0 + 0.5 * tab1_dfr
        q_vacuous = -0.5 * tab1_dfr - 4.0

        print(
            f"    {name} (|M_1|=2^{m1_bits}, |M_2|=2^{m2_bits}, exact delta=2^{dfr_exact:.2f}, Table 1=2^{tab1_dfr}, "
            f"NGCC Q-target={ngcc_q}b, spec Q-claim={spec_q}b):"
        )
        print(
            f"      union-bound G_3 term: q_H=1 -> 2^{repaired_q1:+.2f}, "
            f"q_H=2^64 -> 2^{repaired_q64:+.2f}, q_H=2^80 -> 2^{repaired_q80:+.2f}"
        )
        print(
            f"      unproven printed 16(q_H+1)sqrt(delta): q_H=1 -> 2^{printed_q1:.1f}, "
            f"q_H=2^64 -> 2^{printed_q64:.1f}, q_H=2^80 -> 2^{printed_q80:.1f} (>=1 at q_H=2^{q_vacuous:.1f})"
        )

        if name == "NTRE-128":
            if not (repaired_q64 > -80.0 and repaired_q80 > -80.0 and abs(repaired_q80 - (-26.96)) < 0.05):
                fail(f"NTRE-128 union-bound check unexpected: {repaired_q80}")
        elif name == "NTRE-256":
            if not (repaired_q1 >= 5.0 and printed_q64 > -128.0 and q_vacuous < spec_q):
                fail("NTRE-256 vacuity/shortfall check failed")
        elif name == "NTRE-512":
            if not (repaired_q1 >= 5.0 and printed_q1 > -256.0 and q_vacuous < spec_q):
                fail("NTRE-512 vacuity/shortfall check failed")


def main() -> int:
    audit_sources()
    verify_counterexamples()
    verify_ntre_bounds()
    print(
        f"PROOF-GAP {ID}: Theorem 3.3 swaps E_F and max_{{r in M_2}} in Game G_3; "
        f"the valid union bound over M_2 makes the QROM bound >= 32 > 1 at q_H=1 on NTRE-256/512 "
        f"and 2^-26.96 > 2^-80 at q_H=2^80 (2^-42.96 at 2^64) on NTRE-128, while even the unproven "
        f"printed 16(q_H+1)sqrt(delta_ac) term misses NGCC quantum targets (2^-144 > 2^-256 at q_H=1 "
        f"on NTRE-512; 2^-117 > 2^-128 at q_H=2^64 on NTRE-256). No CCA attack is shown"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
