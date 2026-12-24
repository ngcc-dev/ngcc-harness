#!/usr/bin/env python3
"""sign-23-9: Section 4 concrete security bounds omit Q_S and B factors, evaluate
reprogramming at alpha = 2*lambda - 2, and leave the Renyi log-approximation term unfinished.

This witness checks the cited Round-1 passages in sign-23/sign-23-spec.pdf (Table 10 on
p. 51; Section 4.1.4 pp. 70-74; Section 4.2.2 p. 76; Theorems 3-5 pp. 77, 81-83; Section 4.2.3
pp. 87-90) and evaluates the concrete numerical bounds at Q_S = 2^80 (and Q_S = 2^64):

  1. Restart-cap selection B = 5/9/18 from beta^B < 2^-lambda omits Q_S from Q_S * beta^B.
  2. Reprogramming bounds in Theorems 3-5 evaluated at the stated min-entropy alpha = 2*lambda - 2
     (254/510/1022 bits) miss 2^-lambda in ROM at all three levels and reach 0.29 (0.43 combined
     across Theorems 4 and 5) in QROM for SHUTTLE-128 at Q_S = Q_H = 2^80 (and miss 2^-128 for
     SHUTTLE-256).
  3. The Renyi prefactor prod_{k=1}^6 M_k^(B * Q_S * e_k) in Theorems 3-4 omits the B factor in
     Section 4.1.4's 1 + 2^-82 target, hardcodes Renyi order alpha = 2*lambda = 512 even for
     SHUTTLE-512 (true order 2*lambda = 1024), and leaves the log-approximation term M_5
     explicitly "(to be completed)" on p. 74.
"""
from __future__ import annotations

import math
import os
import shutil
import subprocess
import sys
from pathlib import Path

ID = "sign-23-9"
HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("NGCC_ROOT") or HERE.parent)
SPEC = ROOT / "sign-23" / "sign-23-spec.pdf"

# Round-1 parameters from Table 10 (p. 51), Section 4.1.4 (pp. 71-73),
# Section 4.2.2 (p. 76), and Section 4.2.3 (pp. 88-89).
LEVELS = (
    # name, lam, lam_q, n, l, m, B, tau, Bk, log2_dt_spec, log2_r512_spec
    ("SHUTTLE-128", 128, 80,  256,  3, 3, 5,  42,  295.06, -46.40, -84.80),
    ("SHUTTLE-256", 256, 128, 512,  3, 2, 9,  58,  296.19, -45.50, -83.00),
    ("SHUTTLE-512", 512, 256, 1024, 3, 2, 18, 115, 292.76, -45.87, -83.74),
)

R_WIDTH = 825.0
BETA_LOG2 = -30.0
DELTA_EXP = 2.0 ** -53.49
M1_SINGLE_INC = 2.0 ** -95.40


def page_text(page_num: int) -> str:
    return subprocess.run(
        ["pdftotext", "-f", str(page_num), "-l", str(page_num), str(SPEC), "-"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def check_spec_passages() -> bool:
    need = {
        51: ["Table 10: Parametrizations with SUF", "825", "295.06", "296.19", "292.76", "2−30"],
        70: ["4.1.4", "qs < 280", "1 + 2−82", "For λ ≤ 256"],
        71: ["295.06", "296.19", "292.76", "−46.40", "−45.50", "−45.87"],
        72: ["α = 2λ = 512", "−84.80", "−83.00", "−83.74"],
        73: ["α = 2λ = 512", "−95.84", "−94.90", "−92.92"],
        74: ["For λ ≤ 256", "(to be completed)"],
        76: ["β B < 2−λ", "B128 = 5,", "B256 = 9,", "B512 = 18"],
        77: ["Theorem 3.", "2−α · B · QS · (B · QS + QH + 1)", "2−α/2 · 3B · QS"],
        81: ["Theorem 4.", "QS (β + B · 2", "· B · QS · B · QS + QH + 1", "· 3B · QS ·"],
        82: ["Pr[Event2", "(9)", "Theorem 5."],
        83: ["QS · β B", "2−α · B · QS · (B · QS + QH + 1)", "2−α/2 · 3BQS"],
        88: ["> 2λ − 2 = n − 2", "254, 510, 1022", "value α used in Theorems 3–5"],
        89: ["1 + 2−95.40", "2−106.98", "1 + 2−82", "1 + 2−84", "Step M4", "−92 ."],
        90: ["Step M5", "budget of 1 + 2−82"],
    }
    for pno, snippets in need.items():
        txt = page_text(pno)
        for snip in snippets:
            if snip not in txt:
                print(f"NOT CONFIRMED {ID}: {snip!r} not found on physical/printed p. {pno}")
                return False
    return True


def eval_intrinsic_eps(r: float, bk: float) -> float:
    bmin = r / bk
    num = 2.0 * bmin * math.sqrt(2.0 * math.pi) * math.exp(-0.5 * (math.pi ** 2) * (bmin ** 2))
    den = (1.0 - math.exp(-2.0 * (math.pi ** 2) * (bmin ** 2))) * math.exp(-1.0 / (2.0 * (bmin ** 2)))
    return num / den


def lemma5_ln_renyi(order: int, delta: float) -> float:
    # ln R_a <= (1 / (a - 1)) * ln(1 + a * (a - 1) * delta^2 / (2 * (1 - delta)^(a + 1)))
    inner = order * (order - 1) * (delta ** 2) / (2.0 * ((1.0 - delta) ** (order + 1)))
    return math.log1p(inner) / (order - 1)


def main() -> int:
    if not shutil.which("pdftotext"):
        print(f"SKIP {ID}: pdftotext not found")
        return 77
    if not SPEC.is_file():
        print(f"SKIP {ID}: {SPEC} not found")
        return 77

    if not check_spec_passages():
        return 1
    print("spec: verified Round-1 sign-23-spec.pdf passages on pp. 51, 70-74, 76-77, 81-83, 88-90")

    ok = True

    # 1. Restart-cap selection B omitting Q_S from Q_S * beta^B
    print("\n[1] Restart-cap term Q_S * beta^B (Section 4.2.2 p. 76; Theorems 4-5 pp. 81-83):")
    for name, lam, _lam_q, _n, _l, _m, B, *_rest in LEVELS:
        beta_b_log2 = B * BETA_LOG2
        qs80_log2 = 80.0 + beta_b_log2
        qs64_log2 = 64.0 + beta_b_log2
        miss80 = qs80_log2 - (-lam)
        miss64 = qs64_log2 - (-lam)
        min_b80 = (lam + 80) // 30 + 1
        min_b64 = (lam + 64) // 30 + 1
        print(
            f"  {name} (B={B}, beta=2^-30): beta^B = 2^{beta_b_log2:.0f} (< 2^-{lam} control); "
            f"Q_S*beta^B = 2^{qs80_log2:.0f} at Q_S=2^80 (misses 2^-{lam} by {miss80:.0f} bits; needs B>={min_b80}), "
            f"2^{qs64_log2:.0f} at Q_S=2^64 (misses by {miss64:.0f} bits; needs B>={min_b64})"
        )
        ok &= beta_b_log2 < -lam and qs80_log2 > -lam and qs64_log2 > -lam

    # 2. Reprogramming terms evaluated at stated min-entropy alpha = 2*lambda - 2
    print("\n[2] Reprogramming bounds at stated alpha = 2*lambda - 2 (Section 4.2.3 pp. 87-88; Theorems 3-5 pp. 77, 81, 83):")
    for name, lam, lam_q, _n, _l, _m, B, *_rest in LEVELS:
        alpha = 2 * lam - 2
        qs80 = 2 ** 80
        qs64 = 2 ** 64
        qh_rom = 2 ** lam
        qh_qrom = 2 ** lam_q

        # ROM single-theorem term: 2^-alpha * B * Q_S * (B * Q_S + Q_H + 1)
        rom80_log2 = -alpha + math.log2(B) + 80.0 + math.log2(B * qs80 + qh_rom + 1)
        rom64_log2 = -alpha + math.log2(B) + 64.0 + math.log2(B * qs64 + qh_rom + 1)

        # QROM single-theorem term (Thm 3/4): 2^(-alpha/2) * 3*B*Q_S * sqrt(B*Q_S + Q_H + 1)
        # Theorem 5 adds (1/2)x this term, so Thm 4 + Thm 5 combined is 1.5x.
        qrom80_log2 = -alpha / 2.0 + math.log2(3 * B) + 80.0 + 0.5 * math.log2(B * qs80 + qh_qrom + 1)
        qrom80_val = 2.0 ** qrom80_log2
        qrom80_comb = 1.5 * qrom80_val
        qrom80_comb_log2 = math.log2(qrom80_comb)
        qrom64_log2 = -alpha / 2.0 + math.log2(3 * B) + 64.0 + 0.5 * math.log2(B * qs64 + qh_qrom + 1)

        qrom_extra = (
            f" ({qrom80_val:.4f}), Thm4+5 combined = 2^{qrom80_comb_log2:.2f} ({qrom80_comb:.4f})"
            if qrom80_val >= 1e-4
            else f", Thm4+5 combined = 2^{qrom80_comb_log2:.2f}"
        )
        print(
            f"  {name} (alpha={alpha}, B={B}): "
            f"ROM(Q_H=2^{lam}) single = 2^{rom80_log2:.2f} at Q_S=2^80 (misses 2^-{lam} by {rom80_log2 + lam:.2f} bits), "
            f"2^{rom64_log2:.2f} at Q_S=2^64 (misses by {rom64_log2 + lam:.2f} bits); "
            f"QROM(Q_H=2^{lam_q}, Q_S=2^80) single = 2^{qrom80_log2:.2f}{qrom_extra}; "
            f"QROM(Q_S=2^64) single = 2^{qrom64_log2:.2f}"
        )
        ok &= rom80_log2 > -lam and rom64_log2 > -lam
        if lam == 128:
            # Thresholds where SHUTTLE-128 QROM combined term exceeds 1
            # 1.5 * 2^-127 * 3*5*2^80 * sqrt(5*2^80 + Q_H + 1) = 1
            qh_thresh_comb = ((2.0 ** 47) / (1.5 * 3.0 * B)) ** 2 - B * qs80 - 1.0
            qh_thresh_single = ((2.0 ** 47) / (3.0 * B)) ** 2 - B * qs80 - 1.0
            q_eq_thresh = ((2.0 ** 127) / (1.5 * 3.0 * B * math.sqrt(B + 1))) ** (2.0 / 3.0)
            qrom_b7_single = 2.0 ** (-alpha / 2.0 + math.log2(3 * 7) + 80.0 + 0.5 * math.log2(7 * qs80 + qh_qrom + 1))
            qrom_b7_comb = 1.5 * qrom_b7_single
            print(
                f"    SHUTTLE-128 QROM detail: combined Thm4+5 hits 1 at Q_H=2^{math.log2(qh_thresh_comb):.2f} "
                f"(single hits 1 at Q_H=2^{math.log2(qh_thresh_single):.2f}) for Q_S=2^80, "
                f"or at Q_S=Q_H=2^{math.log2(q_eq_thresh):.2f}; "
                f"with B=7 at Q_S=Q_H=2^80: single={qrom_b7_single:.4f}, combined={qrom_b7_comb:.4f}"
            )
            ok &= qrom80_val > 0.28 and qrom80_comb > 0.43
        elif lam == 256:
            ok &= qrom80_log2 > -lam_q
        elif lam == 512:
            # Control: SHUTTLE-512 QROM stays below 2^-256
            ok &= qrom80_log2 < -lam_q

    # 3. Renyi prefactor prod_{k=1}^6 M_k^(B * Q_S * e_k), hardcoded order 512, and unfinished M_5
    print("\n[3] Renyi prefactor prod M_k^(B*Q_S*e_k) at Q_S=2^80 and Section 4.1.4 issues (pp. 70-74, 77, 81, 88-90):")
    qs80 = 2 ** 80
    for name, lam, _lam_q, n, l, m, B, tau, bk, log2_dt_spec, log2_r512_spec in LEVELS:
        orders = (2 * lam + 1, 2 * lam - 1, 2 * lam, 2 * lam, 2 * lam, 2 * lam)
        es = []
        acc = 1.0
        for a in orders:
            acc *= (a - 1) / a
            es.append(acc)
        e1, e2, e3, e4, e5, e6 = es

        # M1: (1 + 2^-95.40)^((l + m + 1) * n)
        ln_m1 = (l + m + 1) * n * math.log1p(M1_SINGLE_INC)
        log2_m1_m1 = math.log2(math.expm1(ln_m1))

        # M2: Lemma 5 at order 2*lam - 1 raised to (l + m + 1) * n
        ln_m2 = (l + m + 1) * n * lemma5_ln_renyi(2 * lam - 1, DELTA_EXP)
        log2_m2_m1 = math.log2(math.expm1(ln_m2))

        # M3 (spec-table delta_tau_int) at true order 2*lam: R_{2*lam} - 1 ~= lam * (delta_tau_int)^2
        dt_spec = 2.0 ** log2_dt_spec
        ln_m3_spec_true = lemma5_ln_renyi(2 * lam, dt_spec)
        log2_m3_spec_true_m1 = math.log2(math.expm1(ln_m3_spec_true))
        ln_m3_spec_512 = lemma5_ln_renyi(512, dt_spec)
        log2_m3_spec_512_m1 = math.log2(math.expm1(ln_m3_spec_512))

        # M3 (exact Lemma 3 + Lemma 5 from Table 10 r/Bk) at true order 2*lam
        eps_int = eval_intrinsic_eps(R_WIDTH, bk)
        dt_exact = math.expm1(tau * math.log1p(eps_int))
        ln_m3_exact_true = lemma5_ln_renyi(2 * lam, dt_exact)
        log2_m3_exact_true_m1 = math.log2(math.expm1(ln_m3_exact_true))

        # prod_{k=1}^3 M_k^(B * Q_S * e_k) in log2
        prod_spec_e = (B * qs80 / math.log(2.0)) * (e1 * ln_m1 + e2 * ln_m2 + e3 * ln_m3_spec_true)
        prod_spec_noe = (B * qs80 / math.log(2.0)) * (ln_m1 + ln_m2 + ln_m3_spec_true)
        prod_exact_e = (B * qs80 / math.log(2.0)) * (e1 * ln_m1 + e2 * ln_m2 + e3 * ln_m3_exact_true)

        # Raised B = 7/12/20
        min_b80 = (lam + 80) // 30 + 1
        prod_spec_bmin = (min_b80 * qs80 / math.log(2.0)) * (e1 * ln_m1 + e2 * ln_m2 + e3 * ln_m3_spec_true)
        prod_exact_bmin = (min_b80 * qs80 / math.log(2.0)) * (e1 * ln_m1 + e2 * ln_m2 + e3 * ln_m3_exact_true)

        # Ceiling bounds M1<=1+2^-82, M2<=1+2^-84, M3<=1+2^-82 from Section 4.2.3
        prod_caps = (B * qs80 / math.log(2.0)) * (
            e1 * math.log1p(2.0 ** -82) + e2 * math.log1p(2.0 ** -84) + e3 * math.log1p(2.0 ** -82)
        )
        e6_loss_bits = (1.0 - e6) * lam

        print(
            f"  {name} (B={B}, 2*lam={2*lam}, e6={e6:.5f}, (1-e6)*lam={e6_loss_bits:.2f} bits):\n"
            f"    log2(M1-1)={log2_m1_m1:.2f}, log2(M2-1)={log2_m2_m1:.2f}, "
            f"log2(M3-1) at 2*lam={log2_m3_spec_true_m1:.2f} (spec-table dt; hardcoded 512: {log2_m3_spec_512_m1:.2f}, "
            f"printed p. 72: {log2_r512_spec:.2f}) / {log2_m3_exact_true_m1:.2f} (exact Table 10 Lemma 3+5)\n"
            f"    prod_{{k=1}}^3 M_k^(B*Q_S*e_k) at B={B}: "
            f"2^{prod_spec_e:.2f} (spec-table dt; 2^{prod_spec_noe:.2f} without e_k) / "
            f"2^{prod_exact_e:.2f} (exact Table 10 Lemma 3+5); "
            f"at B={min_b80}: 2^{prod_spec_bmin:.2f} / 2^{prod_exact_bmin:.2f}; "
            f"at §4.2.3 caps (2^-82,2^-84,2^-82): 2^{prod_caps:.2f}"
        )
        if lam == 512:
            # Verify SHUTTLE-512 order-512 -> order-1024 doubling (+1.00 bit)
            ok &= abs((log2_m3_spec_true_m1 - log2_m3_spec_512_m1) - 1.0) < 0.01
            ok &= prod_spec_e > 8.0 and prod_exact_e > 8.5

    if not ok:
        print(f"\nNOT CONFIRMED {ID}: one or more Section 4 checks failed")
        return 1

    print(
        f"\nPROOF GAP {ID} Shuttle CONFIRMED: Section 4 concrete proof-bound shortfalls at Q_S=2^80 "
        "(Q_S*beta^B misses 2^-lambda at all 3 levels; alpha=2*lambda-2 reprogramming misses 2^-lambda "
        "in ROM at all 3 levels and reaches 0.29/0.43 in QROM at SHUTTLE-128; Renyi prefactor "
        "prod M_1..M_3^(B*Q_S*e_k) inflates by 2^0.44/2^2.61/2^8.18 [2^0.44/2^2.66/2^8.69 exact] "
        "before M_4, unfinished M_5 '(to be completed)' on p. 74, and e_6)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
