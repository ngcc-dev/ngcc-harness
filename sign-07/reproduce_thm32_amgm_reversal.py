#!/usr/bin/env python3
"""sign-07-16 (Status: Proof gap, Severity: Low): Proof of Theorem 3.2 in CS's
specification (sign-07-spec.pdf, PDF p. 23 / printed p. 22) reverses the AM-GM
inequality across 100% of nonzero interior points on CS-128, CS-256, and CS-512
(and omits the outer square root on M'_i on the same page), while setting M_i
(M0[] in params.h) to the larger RHS expression yields a conservative valid
upper bound so p_i <= 1 holds in sampling.c and output correctness/paHVZK of
rejection sampling is unaffected.

Pure Python 3 standard library only; writes no files.
"""
from __future__ import annotations

import math
import os
import re
import sys
from pathlib import Path

ID = "sign-07-16"
HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("NGCC_ROOT", str(HERE.parent))).resolve()
CAND = ROOT / "sign-07"
IMPL = CAND / "Implementations"
SPEC_MD = CAND / "sign-07-spec.md"

LEVELS = (128, 256, 512)


def fail(msg: str) -> None:
    print(f"NOT CONFIRMED {ID}: {msg}", file=sys.stderr)
    raise SystemExit(1)


def parse_cs_params(params_h: Path) -> dict[int, dict[str, object]]:
    text = params_h.read_text(encoding="utf-8", errors="replace")
    out: dict[int, dict[str, object]] = {}
    for m in re.finditer(r"#(?:if|elif)\s+lambda\s*==\s*(\d+)(.*?)(?=#(?:elif|else|endif))", text, re.S):
        lam = int(m.group(1))
        if lam not in LEVELS or lam in out:
            continue
        body = m.group(2)

        def grab(name: str) -> int:
            gm = re.search(rf"#define\s+{name}\s+([0-9]+)", body)
            if not gm:
                fail(f"missing {name} in CS-{lam}")
            return int(gm.group(1))  # type: ignore[union-attr]

        m0_match = re.search(r"M0\[\]\s*=\s*\{([^}]+)\}", body)
        if not m0_match:
            fail(f"missing M0[] in CS-{lam}")
        m0 = [int(tok.strip().rstrip("uUlL"), 0) for tok in m0_match.group(1).split(",") if tok.strip()]

        out[lam] = {
            "n": grab("n"),
            "k": grab("k"),
            "l": grab("l"),
            "tau": grab("tau"),
            "taup": grab("taup"),
            "a0": grab("a0"), "b0": grab("b0"), "B0": grab("B0"),
            "a1": grab("a1"), "b1": grab("b1"), "B1": grab("B1"),
            "a2": grab("a2"), "b2": grab("b2"), "B2": grab("B2"),
            "M0": m0,
        }
    if tuple(sorted(out)) != LEVELS:
        fail(f"unexpected lambda blocks in {params_h}: {sorted(out)}")
    return out


def audit_sources() -> dict[int, dict[str, object]]:
    if not IMPL.is_dir():
        fail(f"missing {IMPL}")

    hdrs: list[Path] = []
    for kind in ("Reference", "Optimized"):
        for lam in LEVELS:
            tdir = IMPL / f"{kind}_Implementation" / f"CS-{lam}"
            ph = tdir / "params.h"
            sc = tdir / "sampling.c"
            if not ph.is_file() or not sc.is_file():
                fail(f"missing {ph} or {sc}")
            sc_txt = sc.read_text(encoding="utf-8", errors="replace")
            if "bA += Approx(&A, A, M0[i]);" not in sc_txt or "if (bA > 0 || (bA == bB && A > B))" not in sc_txt:
                fail(f"{sc} missing expected M0[i] rejection check")
            hdrs.append(ph)

    norm0 = re.sub(r"#define\s+lambda\s+\d+", "#define lambda XXX", hdrs[0].read_text(encoding="utf-8"))
    for ph in hdrs[1:]:
        if re.sub(r"#define\s+lambda\s+\d+", "#define lambda XXX", ph.read_text(encoding="utf-8")) != norm0:
            fail(f"{ph} differs from {hdrs[0]} outside `#define lambda`")

    print(f"[1] Source audit: verified params.h (M0[]) and sampling.c p_i <= 1 check across all {len(hdrs)} CS trees")

    if SPEC_MD.is_file():
        md = SPEC_MD.read_text(encoding="utf-8")
        for needle in (
            r"M_i \ge \frac{2A^i}{A^{i+1}}\frac{g(\mathbf{x})}{g(\mathbf{x}+\mathbf{r}) + g(\mathbf{x}-\mathbf{r})} \ge \frac{A^i}{A^{i+1}}\frac{g(\mathbf{x})}{\sqrt{g(\mathbf{x}+\mathbf{r})g(\mathbf{x}-\mathbf{r})}}",
            r"\prod_{j=1}^{n}\frac{f_0^2((\mathbf{x}_0)_j)}",
        ):
            if needle not in md:
                fail(f"sign-07-spec.md missing expected Theorem 3.2 formula `{needle[:48]}...`")
        print("[2] Specification check (sign-07-spec.md): verified Theorem 3.2 reversed >= AM-GM step (:747) and squared M'_i display (:759)")
    else:
        print("[2] Specification check: sign-07-spec.md not present in this checkout (C sources verified directly)")

    return parse_cs_params(hdrs[0])


def cm_exact_counts(a: int, b: int) -> tuple[list[int], int]:
    """Exact integer counts (scaled by 2^(2*a*b)) of 1D Centered Multinomial CM(a, b)
    via 2*a O(N) sliding-window prefix-sum convolutions with [1]*2^b.
    """
    w = 1 << b
    cur = [1]
    for _ in range(2 * a):
        n_out = len(cur) + w - 1
        nxt = [0] * n_out
        acc = 0
        for i in range(n_out):
            if i < len(cur):
                acc += cur[i]
            if i >= w:
                acc -= cur[i - w]
            nxt[i] = acc
        cur = nxt
    return cur, len(cur) // 2


def verify_amgm_and_m0(params: dict[int, dict[str, object]]) -> None:
    print("[3] Exact 1D Centered Multinomial AM-GM reversal check and params.h M0[] conservatism:")
    for lam in LEVELS:
        p = params[lam]
        n = int(p["n"])  # type: ignore[arg-type]
        k = int(p["k"])  # type: ignore[arg-type]
        l = int(p["l"])  # type: ignore[arg-type]
        tau = int(p["tau"])  # type: ignore[arg-type]
        taup = int(p["taup"])  # type: ignore[arg-type]
        a0, b0, B0 = int(p["a0"]), int(p["b0"]), int(p["B0"])  # type: ignore[arg-type]
        a1, b1, B1 = int(p["a1"]), int(p["b1"]), int(p["B1"])  # type: ignore[arg-type]
        a2, b2, B2 = int(p["a2"]), int(p["b2"]), int(p["B2"])  # type: ignore[arg-type]
        m0_arr = list(p["M0"])  # type: ignore[arg-type]

        f0, mid0 = cm_exact_counts(a0, b0)
        f1, mid1 = cm_exact_counts(a1, b1)
        f2, mid2 = cm_exact_counts(a2, b2)

        # 1. Verify strict reversal LHS < RHS at 100% of nonzero interior points x in [1, B_p - 1]
        #    and equality control at r = 0.
        summary_parts = []
        for label, f, mid, b_lim, r in (
            ("y0(r=1)", f0, mid0, B0, 1),
            (f"y1(r={taup})", f1, mid1, B1, taup),
            (f"y2(r={taup})", f2, mid2, B2, taup),
        ):
            viol = 0
            checked = 0
            max_diff = 0.0
            for x in range(1, b_lim):
                gx = f[mid + x]
                gp = f[mid + x + r]
                gm = f[mid + x - r]
                if gx <= 0 or gp <= 0 or gm <= 0:
                    fail(f"CS-{lam} {label}: unexpected zero PMF inside [1, {b_lim - 1}] at x={x}")
                # Exact integer cross-comparison: 2/(gp+gm) < 1/sqrt(gp*gm) <=> 4*gp*gm < (gp+gm)^2 <=> (gp-gm)^2 > 0
                if gp == gm:
                    fail(f"CS-{lam} {label}: unexpected gp == gm at nonzero x={x}")
                lhs = (2.0 * gx) / (gp + gm)
                rhs = gx / math.sqrt(gp * gm)
                checked += 1
                if gp * gm * 4 < (gp + gm) ** 2 and lhs < rhs:
                    viol += 1
                    max_diff = max(max_diff, rhs - lhs)
            if viol != b_lim - 1 or checked != b_lim - 1:
                fail(f"CS-{lam} {label}: expected {b_lim - 1}/{b_lim - 1} strict violations, got {viol}/{checked}")
            summary_parts.append(f"{label} {viol}/{checked} (max diff {max_diff:.3e})")

        # r = 0 clean control on f0
        for x in range(0, B0):
            gx = f0[mid0 + x]
            if abs((2.0 * gx) / (gx + gx) - gx / math.sqrt(gx * gx)) > 1e-15:
                fail(f"CS-{lam}: r=0 equality control failed at x={x}")

        # 2. Verify M0[i] in params.h across all N iterations incorporates the outer square root
        #    and meets a product-of-maxima upper bound on M'_{i,RHS} (not an exact supremum).
        n_iter = (tau + taup - 1) // taup
        if len(m0_arr) != n_iter:
            fail(f"CS-{lam}: M0[] length {len(m0_arr)} != N={n_iter}")

        for i in range(n_iter):
            t_ip1 = min((i + 1) * taup, tau)
            r_step = min(taup, tau - i * taup)
            mx0_rhs = max(f0[mid0 + x] / math.sqrt(f0[mid0 + x + 1] * f0[mid0 + x - 1]) for x in range(B0 - (i + 1) + 1))
            mx1_rhs = max(f1[mid1 + x] / math.sqrt(f1[mid1 + x + r_step] * f1[mid1 + x - r_step]) for x in range(B1 - t_ip1 + 1))
            mx2_rhs = max(f2[mid2 + x] / math.sqrt(f2[mid2 + x + r_step] * f2[mid2 + x - r_step]) for x in range(B2 - t_ip1 + 1))
            # A product of coordinate-wise maxima upper-bounds the product's supremum;
            # it is not an exact supremum or an acceptance-overhead measurement.
            rhs_product_bound = (mx0_rhs ** r_step) * (mx1_rhs ** (l * n)) * (mx2_rhs ** (k * n))
            code_mprime = (2.0 ** 64) / m0_arr[i]
            if code_mprime + 1e-9 < rhs_product_bound:
                fail(f"CS-{lam} iter {i}: M0[{i}] below product-of-maxima RHS upper bound ({code_mprime} vs {rhs_product_bound})")

        print(
            f"    CS-{lam}: LHS < RHS at {', '.join(summary_parts)}; "
            f"all {n_iter} M0[i] satisfy 2^64/M0[i] >= product-of-maxima RHS upper bound "
            "(not an exact supremum or acceptance-overhead calculation)"
        )


def main() -> int:
    params = audit_sources()
    verify_amgm_and_m0(params)
    print(
        f"PROOF-GAP {ID}: Theorem 3.2's proof (p. 23) reverses AM-GM (writing >= instead of <=) across "
        f"100% of nonzero interior points on CS-128, CS-256, and CS-512 (and omits the outer square root "
        f"on M'_i in the display equation), but setting M_i (M0[] in params.h) to the larger RHS yields a "
        f"conservative rejection constant so p_i <= 1 holds across all coordinates in sampling.c"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
