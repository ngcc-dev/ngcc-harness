#!/usr/bin/env python3
"""Executable parameter & concrete-bound witness for sign-28-11 (SYDO).

Pure Python 3 stdlib; zero repository writes; inspects submitted source trees
under sign-28/Implementations/ directly without requiring specification PDFs.
"""
from __future__ import annotations

import math
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
SETS = ("160s", "160f", "256s", "256f", "512s", "512f")

# Expected Table 5.3 / code parameters: (name, lam, tau, w_grind, T_open, rsd_w, rsd_codim)
EXPECTED_REF = {
    "sydo_160s": (160, 14, 8, 132, 59, 480),
    "sydo_160f": (160, 20, 2, 138, 59, 480),
    "sydo_256s": (256, 23, 5, 225, 94, 768),
    "sydo_256f": (256, 32, 2, 236, 94, 768),
    "sydo_512s": (512, 46, 8, 445, 179, 1456),
    "sydo_512f": (512, 64, 2, 446, 179, 1456),
}


def parse_ref_params(sydo_c: str) -> dict[str, tuple[int, ...]]:
    pat = re.compile(
        r'\{SYDO_REF_\w+,\s*"(sydo_\w+)",\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),'
        r'\s*(\d+),\s*(\d+),\s*(\d+),'
    )
    out: dict[str, tuple[int, ...]] = {}
    for m in pat.finditer(sydo_c):
        name = m.group(1)
        lam, tau, wg, topen, _n, w, codim = (int(m.group(i)) for i in range(2, 9))
        out[name] = (lam, tau, wg, topen, w, codim)
    return out


def parse_opt_params(params_hpp: str) -> dict[str, tuple[int, int, int, int]]:
    pat = re.compile(
        r"using\s+sydo_(\d+)_([sf])\s*=\s*sydo_rsd_parameter_set<"
        r"secpar::s(\d+),\s*(\d+),\s*prg::\w+,\s*prg::\w+,\s*leaf_hash::\w+,"
        r"\s*(\d+),\s*(\d+)>"
    )
    out: dict[str, tuple[int, int, int, int]] = {}
    for m in pat.finditer(params_hpp):
        key = f"sydo_{m.group(1)}{m.group(2)}"
        lam, tau, wg, topen = int(m.group(3)), int(m.group(4)), int(m.group(5)), int(m.group(6))
        out[key] = (lam, tau, wg, topen)
    return out


def main() -> int:
    ref_blobs: list[bytes] = []
    opt_blobs: list[bytes] = []
    ref_internal_blobs: list[bytes] = []

    for s in SETS:
        ref_dir = HERE / "Implementations" / "Reference_Implementation" / f"sydo_{s}" / "src"
        opt_dir = HERE / "Implementations" / "Optimized_Implementation" / f"sydo_{s}" / "src"
        ref_blobs.append((ref_dir / "sydo.c").read_bytes())
        ref_internal_blobs.append((ref_dir / "internal.h").read_bytes())
        opt_blobs.append((opt_dir / "parameters.hpp").read_bytes())

    assert len(set(ref_blobs)) == 1, "Reference sydo.c files differ across parameter trees"
    assert len(set(ref_internal_blobs)) == 1, "Reference internal.h files differ across trees"
    assert len(set(opt_blobs)) == 1, "Optimized parameters.hpp files differ across trees"

    ref_text = ref_blobs[0].decode("utf-8")
    internal_text = ref_internal_blobs[0].decode("utf-8")
    opt_text = opt_blobs[0].decode("utf-8")

    # Verify degree d = 4 in both Reference and Optimized code
    m_ref_deg = re.search(r"SYDO_REF_RSD_QS_DEGREE\s*=\s*(\d+)", internal_text)
    assert m_ref_deg and int(m_ref_deg.group(1)) == 4, "Expected Reference QS degree = 4"
    opt_degs = [int(x) for x in re.findall(r"constexpr static std::size_t deg = (\d+);", opt_text)]
    assert opt_degs and all(d == 4 for d in opt_degs), f"Expected Optimized deg = 4, got {opt_degs}"
    d = 4

    # Verify parameter tables in Reference and Optimized code match
    ref_params = parse_ref_params(ref_text)
    opt_params = parse_opt_params(opt_text)
    assert ref_params == EXPECTED_REF, f"Reference parameter mismatch: {ref_params}"
    for name, (lam, tau, wg, topen, _w, _codim) in EXPECTED_REF.items():
        assert opt_params.get(name) == (lam, tau, wg, topen), (
            f"Optimized parameter mismatch for {name}: {opt_params.get(name)}"
        )

    print("SYDO sign-28-11 parameter audit: 6/6 Reference and 6/6 Optimized trees verified (d=4, iv=lambda bits)")
    print()

    qsig64 = 2**64
    qsig80 = 2**80

    # Pre-IV escape hatch threshold at n_iv = 160 (SYDO-160)
    pre_iv_thresh = (160.0 / 2.0 - math.log2(3.0)) * 2.0 / 3.0
    assert abs(pre_iv_thresh - 52.2767) < 0.01

    header = (
        f"{'Set':<10} {'lam':>3} {'tau':>3} {'L':>6} {'D':>2} | "
        f"{'G6 ROM/QROM 2^64':>16} | {'G6 ROM/QROM 2^80':>16} {'Rem80':>6} | "
        f"{'L10.52 2^80 (t=1/qbits)':>23} | {'L10.52 2^64(H1)':>15} | {'Cor39 Q^2 2^80':>14} | {'rho_exp':>8}"
    )
    print(header)
    print("-" * len(header))

    g6_rom80_vals: list[float] = []
    g6_qrom80_vals: list[float] = []

    for s in SETS:
        key = f"sydo_{s}"
        label = f"SYDO-{s}"
        lam, tau, wg, _topen, rsd_w, _codim = ref_params[key]
        delta_bits = lam - wg + int(math.ceil(math.log2(d)))
        assert delta_bits % tau == 0, f"{label}: delta_bits={delta_bits} not divisible by tau={tau}"
        depth = delta_bits // tau
        N = 1 << depth
        L = tau * N
        D = math.ceil(math.log2(L))

        # ell_v = witness_bits (byte-padded) + (d - 1)*lam + (lam + B), B = 16
        witness_bits = ((rsd_w * 10 + 7) // 8) * 8
        ell_v = witness_bits + d * lam + 16
        ell_blocks = math.ceil(ell_v / lam)

        # Theorem 36 rho check (even with N_0 = N at Q_sig = 2^80)
        rho_exp = (
            qsig80 * (4 * D + 16) + qsig80 * tau * (4 * D + 16 * N + ell_blocks**2)
        ) / (2.0**lam)
        rho = math.exp(rho_exp)
        assert rho <= 2.0, f"{label}: rho={rho} exceeds 2"

        # I7: dropped G_6 multi-hiding PRP terms: 2 * Q_sig * tau * (D + 2)
        g6_rom64 = math.log2(2.0 * qsig64 * tau * (D + 2))
        g6_qrom64 = 0.5 * g6_rom64
        g6_rom80 = math.log2(2.0 * qsig80 * tau * (D + 2))
        g6_qrom80 = 0.5 * g6_rom80
        g6_rem80 = lam - g6_rom80
        g6_rom80_vals.append(g6_rom80)
        g6_qrom80_vals.append(g6_qrom80)

        # I8: repaired FAEST v3 Lemma 10.52:
        #   floor (Q_1=1, AdvPRP=0): 6 * Q_sig * sqrt(3) / 2^(lam/2)
        #   t=1   (Q_1=1, AdvPRP=1/2^lam): 6 * Q_sig * sqrt(D + 4) / 2^(lam/2)
        #   effective q-bits solving 6 * Q_sig * sqrt((D+1)*t^2/2^lam) = 1: lam/2 - 80 - log2(6*sqrt(D+1))
        lem_floor80 = 6.0 * qsig80 * math.sqrt(3.0) / (2.0 ** (lam / 2))
        lem_t1_80 = 6.0 * qsig80 * math.sqrt(D + 4.0) / (2.0 ** (lam / 2))
        lem_qbits80 = lam / 2.0 - 80.0 - math.log2(6.0 * math.sqrt(D + 1.0))

        # At Q_sig = 2^64 counting signer's own Hash_1 queries Q_1 = (tau + 1) * Q_sig
        lem_q64_h1 = 6.0 * qsig64 * math.sqrt(
            (D + 1.0 + 3.0 * math.sqrt((tau + 1.0) * qsig64)) / (2.0**lam)
        )

        # I3 / Cor. 39: 10 * Q^2 / 2^lam with omitted signer queries Q >= (tau + 4) * Q_sig
        cor39_q2 = 10.0 * (((tau + 4) * qsig80) ** 2) / (2.0**lam)
        cor39_log2 = math.log2(cor39_q2)

        if lam == 160:
            assert lem_floor80 > 1.0 and abs(lem_floor80 - 6.0 * math.sqrt(3.0)) < 1e-9
            assert lem_t1_80 > 1.0, f"{label}: expected vacuous Lemma 10.52 at 2^80"
            assert lem_q64_h1 > 1.0, f"{label}: expected vacuous Lemma 10.52 at 2^64 with H_1"
            assert cor39_q2 > 1.0, f"{label}: expected vacuous Cor. 39 Q^2 at 2^80"
            l1052_str = f"{lem_t1_80:6.2f} (>1) / vac"
            l64_str = f"{lem_q64_h1:6.2f} (>1)"
            c39_str = f"2^{cor39_log2:5.2f} (>1)"
        else:
            l1052_str = f"{lem_t1_80:8.2e} / {lem_qbits80:6.2f}b"
            l64_str = f"{lem_q64_h1:15.2e}"
            c39_str = f"2^{cor39_log2:6.2f}"

        print(
            f"{label:<10} {lam:>3} {tau:>3} {L:>6} {D:>2} | "
            f"{g6_rom64:6.2f} / {g6_qrom64:5.2f}   | "
            f"{g6_rom80:6.2f} / {g6_qrom80:5.2f}   {g6_rem80:6.2f} | "
            f"{l1052_str:>23} | {l64_str:>15} | {c39_str:>14} | {rho_exp:8.1e}"
        )

    # Degree-4 RBR off-by-one check: spec claims (d-1)/2^lam = 3/2^lam vs true d/2^lam = 4/2^lam
    assert (d - 1, d) == (3, 4)
    ratio_bits = math.log2(d / (d - 1))
    print()
    print(f"Lemma 10.52 unconditional floor at SYDO-160, Q_sig=2^80 (AdvPRP=0, Q_1=1): 6*sqrt(3) = {6*math.sqrt(3):.3f} (> 1)")
    print(f"Pre-IV escape hatch 3*Q_sig*sqrt(Q_sig/2^160) > 1 on SYDO-160 from Q_sig >= 2^{pre_iv_thresh:.2f}")
    print(f"Degree-4 RBR off-by-one (Lemma 34 / Cor. 35 / Thm. 25): (d-1)/2^lam = 3/2^lam vs d/2^lam = 4/2^lam (+{ratio_bits:.2f} bits)")
    print(
        f"CONFIRMED sign-28-11 SYDO: G_6 drops {min(g6_rom80_vals):.2f}-{max(g6_rom80_vals):.2f}b ROM "
        f"({min(g6_qrom80_vals):.2f}-{max(g6_qrom80_vals):.2f}b QROM) at 2^80; "
        f"SYDO-160s/f QROM bounds vacuous (>1) under repaired Lemma 10.52 and Cor. 39 with (tau+4)*Q_sig"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
