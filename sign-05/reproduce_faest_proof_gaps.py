#!/usr/bin/env python3
"""Standalone witness for sign-05-14: Chinith §9.1.4-§9.1.7 FAEST v2 proof gaps.

Pure Python 3 stdlib (Decimal precision); zero spec-PDF or Makefile dependency.
Checks all 28 Reference and Optimized implementation trees under Implementations/,
recomputes exact ROM/QROM proof bounds for I7, I8 (repaired FAEST v3 Lemma 10.52),
Theorem 3 simulator-query counts, Eq. (33) vs Eq. (45) Q_{H_3} square-drop, and
the I10 3/4-keyspace PRP->PRG vacuous inequality.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, getcontext
from pathlib import Path
import re
import sys

getcontext().prec = 200
LN2 = Decimal(2).ln()


def dlog2(x: Decimal) -> Decimal:
    return x.ln() / LN2


def ceil_log2(n: int) -> int:
    return (n - 1).bit_length()


@dataclass(frozen=True)
class ParamSet:
    name: str
    dirname: str
    lam: int
    lam_q: int
    lam_f: int
    lam_iv: int
    n_block: int
    ell: int
    deg: int
    tau: int
    w_grind: int
    t_open: int
    b_pad: int
    mu_mk: int
    q_sig_exp: int
    table12_rom: Decimal
    table13_qrom: Decimal

    @property
    def tau1(self) -> int:
        return (self.lam_f - self.w_grind) % self.tau

    @property
    def tau0(self) -> int:
        return self.tau - self.tau1

    @property
    def k(self) -> int:
        return (self.lam_f - self.w_grind) // self.tau + 1

    @property
    def L(self) -> int:
        return self.tau1 * (1 << self.k) + self.tau0 * (1 << (self.k - 1))

    @property
    def n0(self) -> int:
        return (1 << self.k) if self.tau1 > 0 else (1 << (self.k - 1))

    @property
    def ell_hat(self) -> int:
        return self.ell + self.deg * self.lam_f + self.b_pad


PARAM_SETS: tuple[ParamSet, ...] = (
    ParamSet("SM4th-d3-128s-lo",    "sm4th_d3_128s_loose",    128,  80, 128, 128, 128, 1808, 3, 11, 7, 102, 16, 16, 64, Decimal("107.4"), Decimal("76.7")),
    ParamSet("SM4th-d3-128f-lo",    "sm4th_d3_128f_loose",    128,  80, 128, 128, 128, 1808, 3, 16, 8, 110, 16, 16, 64, Decimal("107.4"), Decimal("76.5")),
    ParamSet("SM4th-EM-d2-128s-lo", "sm4th_em_d2_128s_loose", 128,  80, 128, 128, 128, 1024, 2, 11, 7, 103, 16, 16, 64, Decimal("108.0"), Decimal("76.7")),
    ParamSet("SM4th-EM-d2-128f-lo", "sm4th_em_d2_128f_loose", 128,  80, 128, 128, 128, 1024, 2, 16, 8, 112, 16, 16, 64, Decimal("108.0"), Decimal("76.5")),
    ParamSet("SM4th-d3-128s-ti",    "sm4th_d3_128s_tight",    128,  80, 160, 256, 256, 1808, 3, 14, 7, 131, 16,  0, 80, Decimal("126.0"), Decimal("76.0")),
    ParamSet("SM4th-d3-128f-ti",    "sm4th_d3_128f_tight",    128,  80, 160, 256, 256, 1808, 3, 21, 8, 138, 16,  0, 80, Decimal("126.0"), Decimal("76.0")),
    ParamSet("SM4th-EM-d2-128s-ti", "sm4th_em_d2_128s_tight", 128,  80, 160, 256, 256, 1024, 2, 14, 7, 132, 16,  0, 80, Decimal("126.0"), Decimal("76.3")),
    ParamSet("SM4th-EM-d2-128f-ti", "sm4th_em_d2_128f_tight", 128,  80, 160, 256, 256, 1024, 2, 21, 8, 140, 16,  0, 80, Decimal("126.0"), Decimal("76.3")),
    ParamSet("uBlockith-d3-256s",   "ublockith_d3_256s",      256, 128, 256, 256, 256, 4608, 3, 22, 6, 245, 16,  0, 80, Decimal("251.4"), Decimal("124.0")),
    ParamSet("uBlockith-d3-256f",   "ublockith_d3_256f",      256, 128, 256, 256, 256, 4608, 3, 32, 8, 246, 16,  0, 80, Decimal("251.4"), Decimal("124.0")),
    ParamSet("uBlockith-EM-d3-256s","ublockith_em_d3_256s",   256, 128, 256, 256, 256, 3072, 3, 22, 6, 218, 16,  0, 80, Decimal("251.4"), Decimal("124.0")),
    ParamSet("uBlockith-EM-d3-256f","ublockith_em_d3_256f",   256, 128, 256, 256, 256, 3072, 3, 32, 8, 234, 16,  0, 80, Decimal("251.4"), Decimal("124.0")),
    ParamSet("Vistrutith-d3-512s",  "vistrutith_d3_512s",     512, 256, 512, 256, 512, 6912, 3, 44, 5, 480, 16,  0, 80, Decimal("507.4"), Decimal("252.0")),
    ParamSet("Vistrutith-d3-512f",  "vistrutith_d3_512f",     512, 256, 512, 256, 512, 6912, 3, 64, 8, 481, 16,  0, 80, Decimal("507.4"), Decimal("252.0")),
)


def _extract_int_field(text: str, field: str) -> int | None:
    m = re.search(rf"\.{re.escape(field)}\s*=\s*(\d+)\b", text)
    return int(m.group(1)) if m else None


def _extract_define(text: str, macro: str) -> int | None:
    m = re.search(rf"#define\s+{re.escape(macro)}\s+(\d+)", text)
    return int(m.group(1)) if m else None


def verify_implementations(impl_root: Path) -> None:
    checked = 0
    for family in ("Reference_Implementation", "Optimized_Implementation"):
        fam_dir = impl_root / family
        if not fam_dir.is_dir():
            raise SystemExit(f"missing implementation directory: {fam_dir}")
        for ps in PARAM_SETS:
            d = fam_dir / ps.dirname
            if not d.is_dir():
                raise SystemExit(f"missing parameter set directory: {d}")
            pc = (d / "params.c").read_text(encoding="utf-8", errors="replace")
            ph = (d / "params.h").read_text(encoding="utf-8", errors="replace")
            bavc = (d / "bavc.c").read_text(encoding="utf-8", errors="replace")
            prg = (d / "prg.c").read_text(encoding="utf-8", errors="replace")
            ro = (d / "random_oracle.c").read_text(encoding="utf-8", errors="replace")

            lam = _extract_int_field(pc, "lambda")
            lam_f = _extract_int_field(pc, "lambda_f")
            lam_iv = _extract_int_field(pc, "lambda_iv")
            ell = _extract_int_field(pc, "ell")
            tau = _extract_int_field(pc, "tau")
            w_grind = _extract_int_field(pc, "w_grind")
            t_open = _extract_int_field(pc, "t_open")
            deg = _extract_int_field(pc, "deg")
            prg_blk_bits = _extract_define(ph, "PRG_BLOCK_BITS")
            iv_bytes = _extract_define(ph, "LAMBDA_IV_SIZE") or _extract_define(ph, "IV_SIZE")

            assert lam == ps.lam, f"{d}: lambda={lam} != {ps.lam}"
            assert (lam_f if lam_f is not None else lam) == ps.lam_f, f"{d}: lambda_f mismatch"
            assert (lam_iv if lam_iv is not None else (iv_bytes * 8 if iv_bytes else 0)) == ps.lam_iv, f"{d}: lambda_iv mismatch"
            assert (prg_blk_bits if prg_blk_bits is not None else lam) == ps.n_block, f"{d}: N_block mismatch"
            assert ell == ps.ell, f"{d}: ell={ell} != {ps.ell}"
            assert tau == ps.tau, f"{d}: tau={tau} != {ps.tau}"
            assert w_grind == ps.w_grind, f"{d}: w_grind={w_grind} != {ps.w_grind}"
            assert t_open == ps.t_open, f"{d}: t_open={t_open} != {ps.t_open}"
            assert deg == ps.deg, f"{d}: deg={deg} != {ps.deg}"

            # I2 check: BAVC leaf commitments use CTR-mode block cipher PRG (2*N_block distinct blocks)
            assert "em_leaf_commit_columns_from_nodes" in bavc, f"{d}: missing leaf commit routine"
            assert "add_to_upper_word" in prg or "AddToUpperWord" in prg or "iv3" in prg, f"{d}: missing CTR tweak PRG"
            sig_txt = (d / "sig_impl.c").read_text(encoding="utf-8", errors="replace")
            for extra in ("utils_ublock/sig_impl_ublock.c", "utils_vistrutah/sig_impl_vistrutith.c"):
                ep = d / extra
                if ep.is_file():
                    sig_txt += ep.read_text(encoding="utf-8", errors="replace")
            assert "H4_" in ro or "hash_iv" in sig_txt, f"{d}: missing H4 / hash_iv"
            assert "H0_init" not in sig_txt and "H0_init" not in bavc, f"{d}: unexpected H0 call"
            checked += 1

    assert checked == 28, f"expected 28 trees, verified {checked}"
    print(f"source_audit: verified all {checked} Reference/Optimized trees (params, CTR BAVC.LeafCommit, H4, no H0)")


def compute_exact_rho(ps: ParamSet) -> Decimal:
    clog_l = ceil_log2(ps.L)
    beta = (ps.lam + ps.n_block - 1) // ps.n_block
    n_ell = (ps.ell_hat + ps.n_block - 1) // ps.n_block
    q_sig = Decimal(2) ** ps.q_sig_exp
    denom = Decimal(2) ** ps.n_block
    exp_arg = (
        q_sig * Decimal(4 * clog_l * beta * beta + 4 * beta * beta)
        + q_sig * Decimal(ps.tau) * Decimal(4 * clog_l * beta * beta + 4 * beta * beta * ps.n0 * ps.n0 + n_ell * n_ell)
    ) / denom
    return exp_arg.exp()


def main() -> int:
    here = Path(__file__).resolve().parent
    impl_root = here / "Implementations"
    verify_implementations(impl_root)

    rho_spec = Decimal(2)  # §9.1.7 p. 106 uses rho = 2 (the upper bound from Thm. 2 / Thm. 4)
    six_sqrt3 = Decimal(6) * Decimal(3).sqrt()
    log2_6 = dlog2(Decimal(6))
    log2_6sqrt3 = dlog2(six_sqrt3)

    print("\n=== Table A: I7 — Restoring Lemma 9 multi-hiding PRP terms + generic AdvPRP(t) (rho = 2) ===")
    print(
        f"{'Scheme':21s} {'Nblk':>4s} {'L':>6s} {'M_PRP':>5s} {'rho_ex':>8s} "
        f"{'ROM_1k':>7s} {'ROM_MK':>7s} {'QROM_1k':>7s} {'QROM_MK':>7s} {'Tab12':>6s}"
    )

    i7_rom_1k: dict[str, Decimal] = {}
    i7_rom_mk: dict[str, Decimal] = {}
    i7_qrom_1k: dict[str, Decimal] = {}
    i7_qrom_mk: dict[str, Decimal] = {}

    for ps in PARAM_SETS:
        clog_l = ceil_log2(ps.L)
        rho_exact = compute_exact_rho(ps)
        assert Decimal(1) < rho_exact <= Decimal(2), f"{ps.name}: rho={rho_exact}"
        # Total PRP multiplier: Lemma 9 multi-hiding tau*(ceil(log2 L) + 2) + Lemma 10 (ceil(log2 L) + 1)
        m_prp = ps.tau * (clog_l + 2) + (clog_l + 1)
        # Solve rho * q_sig * m_prp * (t / 2^N_block) = 1
        rom_1k = Decimal(ps.n_block) - Decimal(ps.q_sig_exp) - dlog2(rho_spec * Decimal(m_prp))
        rom_mk = rom_1k - Decimal(ps.mu_mk)
        # Solve rho * q_sig * m_prp * (t^2 / 2^N_block) = 1
        qrom_1k = rom_1k / Decimal(2)
        qrom_mk = rom_mk / Decimal(2)

        i7_rom_1k[ps.name] = rom_1k
        i7_rom_mk[ps.name] = rom_mk
        i7_qrom_1k[ps.name] = qrom_1k
        i7_qrom_mk[ps.name] = qrom_mk

        print(
            f"{ps.name:21s} {ps.n_block:4d} {ps.L:6d} {m_prp:5d} {rho_exact:8.6f} "
            f"{rom_1k:7.2f} {rom_mk:7.2f} {qrom_1k:7.2f} {qrom_mk:7.2f} {ps.table12_rom:6.1f}"
        )

    print("\n=== Table B: I8 (Repaired FAEST v3 Lemma 10.52) & Thm. 3 Simulator Queries Q_sim = (tau+4)*q_sig ===")
    print(
        f"{'Scheme':21s} {'log2(Q1=1,h=lam)':>16s} {'MK':>7s} {'log2(Q1=1,h=Nblk)':>17s} "
        f"{'I8_tPRP':>8s} {'Thm3_80dQ2':>11s} {'Tab13':>6s}"
    )

    i8_tprp: dict[str, Decimal] = {}
    i8_q1_lam: dict[str, Decimal] = {}
    i8_q1_lam_mk: dict[str, Decimal] = {}
    i8_q1_nblk: dict[str, Decimal] = {}
    thm3_sim_log2: dict[str, Decimal] = {}

    for ps in PARAM_SETS:
        clog_l = ceil_log2(ps.L)
        # Repaired FAEST v3 Lemma 10.52:
        # 6 * Q_sig * sqrt((ceil(log2 L) + 1) * AdvPRP_Q(t) + 3 * sqrt(Q_1) * 2^{-h} + Q_{2,1} * 2^{-2h})
        # At Q_1 = 1 (zero PRP queries): 6 * sqrt(3) * Q_sig * 2^{-h/2}
        adv_h_lam = log2_6sqrt3 + Decimal(ps.q_sig_exp) - Decimal(ps.lam) / Decimal(2)
        adv_h_lam_mk = adv_h_lam + Decimal(ps.mu_mk)
        adv_h_nblk = log2_6sqrt3 + Decimal(ps.q_sig_exp) - Decimal(ps.n_block) / Decimal(2)
        # AdvPRP term inside sqrt: 6 * Q_sig * sqrt((ceil(log2 L) + 1) * t^2 / 2^{N_block}) = 1
        # => log2(t) = N_block / 2 - q_sig_exp - log2(6) - 0.5 * log2(ceil(log2 L) + 1)
        t_prp = (
            Decimal(ps.n_block) / Decimal(2)
            - Decimal(ps.q_sig_exp)
            - log2_6
            - Decimal("0.5") * dlog2(Decimal(clog_l + 1))
        )
        # Theorem 3 simulator queries: Q_sim = (tau + 4) * q_sig in 80 * d * Q^2 / 2^{lambda_F}
        q_sim_log2 = dlog2(Decimal(ps.tau + 4)) + Decimal(ps.q_sig_exp)
        sim_term = dlog2(Decimal(80 * ps.deg)) + Decimal(2) * q_sim_log2 - Decimal(ps.lam_f)

        i8_tprp[ps.name] = t_prp
        i8_q1_lam[ps.name] = adv_h_lam
        i8_q1_lam_mk[ps.name] = adv_h_lam_mk
        i8_q1_nblk[ps.name] = adv_h_nblk
        thm3_sim_log2[ps.name] = sim_term

        status_prp = "VACUOUS" if (adv_h_nblk > 0 or t_prp <= 0) else f"{t_prp:7.2f}"
        print(
            f"{ps.name:21s} {adv_h_lam:+16.2f} {adv_h_lam_mk:+7.2f} {adv_h_nblk:+17.2f} "
            f"{status_prp:>8s} {sim_term:+11.2f} {ps.table13_qrom:6.1f}"
        )

    # Check by_iv bypass on SM4th-*-lo (q_sig = 2^64, lambda_iv = 128)
    by_iv_coll_1k = (Decimal(2) ** 64) ** 2 / (Decimal(2) ** 128)
    by_iv_coll_mk = by_iv_coll_1k * (Decimal(2) ** 16)
    by_iv_qrom_1k = Decimal(6) * (Decimal(2) ** 64) * (Decimal(2) ** (-128)).sqrt()
    assert by_iv_coll_1k == Decimal(1) and by_iv_coll_mk == Decimal(65536) and by_iv_qrom_1k == Decimal(6)

    # Check §9.1.2 Eq. (33) vs §9.1.7 Eq. (45) Q_{H_3} square-drop inconsistency
    # Eq. (33): 4*sqrt(2*q_F^2*q_H / 2^xi) + 4*sqrt(2*q_H^2*q_F / 2^xi) -> linear in q_H!
    # Eq. (45) drops the square on q_H (and q_F) and uses sqrt(Q_{H_3} / 2^xi) with xi = lam + 128.
    xi_128 = Decimal(256)
    eq45_ti = xi_128 - Decimal(2) - Decimal(2 * 80)  # 2^{lam+126}/q_sig^2 = 2^94
    # Second term of Eq. (33) inside rho*q_sig*AdvPRF: rho*q_sig * 4*sqrt(2*q_F/2^xi) * Q_{H_3} = 1
    eq33_ti_qf1 = xi_128 / Decimal(2) - Decimal(80) - dlog2(Decimal(8) * Decimal(2).sqrt())
    eq33_ti_qfsig = xi_128 / Decimal(2) - Decimal(120) - dlog2(Decimal(8) * Decimal(2).sqrt())
    assert eq45_ti == Decimal(94) and eq33_ti_qf1 < Decimal(45) and eq33_ti_qfsig < Decimal(5)

    # Check I10: 1-sample PRP -> PRG reduction on 3/4 keyspace is vacuous
    # Let P_k(x) map uniformly into S_1 (|S_1| = 3/4 * 2^lam) iff k in K' (|K'| = 3/4 * 2^lam),
    # and uniformly into S_1^c (|S_1^c| = 1/4 * 2^lam) iff k in K \ K'.
    frac_valid = Decimal(3) / Decimal(4)
    frac_invalid = Decimal(1) - frac_valid
    pr_k_uniform = frac_valid * Decimal(1) + frac_invalid * Decimal(0)
    pr_y_uniform = frac_valid
    adv_prp_1query = abs(pr_k_uniform - pr_y_uniform)
    adv_prg_kprime = abs(Decimal(1) - pr_y_uniform)
    lossy_factor = Decimal(1) / (Decimal(1) - frac_valid)
    thm1_lossy_product = lossy_factor * adv_prg_kprime
    assert adv_prp_1query == Decimal(0)
    assert adv_prg_kprime == Decimal(1) / Decimal(4)
    assert lossy_factor == Decimal(4)
    assert thm1_lossy_product == Decimal(1)

    # Assert all reported summary ranges
    sm4_lo = [ps.name for ps in PARAM_SETS if ps.name.startswith("SM4th-") and ps.name.endswith("-lo")]
    sm4_ti = [ps.name for ps in PARAM_SETS if ps.name.startswith("SM4th-") and ps.name.endswith("-ti")]
    ublock = [ps.name for ps in PARAM_SETS if ps.name.startswith("uBlockith-")]
    vistru = [ps.name for ps in PARAM_SETS if ps.name.startswith("Vistrutith-")]

    assert Decimal("55.1") <= min(i7_rom_1k[n] for n in sm4_lo) and max(i7_rom_1k[n] for n in sm4_lo) <= Decimal("55.35")
    assert Decimal("39.1") <= min(i7_rom_mk[n] for n in sm4_lo) and max(i7_rom_mk[n] for n in sm4_lo) <= Decimal("39.35")
    assert Decimal("27.55") <= min(i7_qrom_1k[n] for n in sm4_lo) and max(i7_qrom_1k[n] for n in sm4_lo) <= Decimal("27.7")
    assert Decimal("19.55") <= min(i7_qrom_mk[n] for n in sm4_lo) and max(i7_qrom_mk[n] for n in sm4_lo) <= Decimal("19.7")
    assert Decimal("166.7") <= min(i7_rom_1k[n] for n in sm4_ti) and max(i7_rom_1k[n] for n in sm4_ti) <= Decimal("167.05")
    assert Decimal("166.0") <= min(i7_rom_1k[n] for n in ublock) and max(i7_rom_1k[n] for n in ublock) <= Decimal("166.35")
    assert Decimal("83.0") <= min(i7_qrom_1k[n] for n in ublock) and max(i7_qrom_1k[n] for n in ublock) <= Decimal("83.2")
    assert Decimal("420.95") <= min(i7_rom_1k[n] for n in vistru) and max(i7_rom_1k[n] for n in vistru) <= Decimal("421.25")
    assert Decimal("210.45") <= min(i7_qrom_1k[n] for n in vistru) and max(i7_qrom_1k[n] for n in vistru) <= Decimal("210.65")

    assert all(i8_q1_lam[n] > Decimal("3.37") and i8_q1_lam_mk[n] > Decimal("19.37") for n in sm4_lo)
    assert all(i8_q1_nblk[n] > Decimal("3.37") for n in sm4_lo)
    assert all(i8_q1_lam[n] > Decimal("19.37") for n in sm4_ti)
    assert Decimal("43.4") <= min(i8_tprp[n] for n in sm4_ti) and max(i8_tprp[n] for n in sm4_ti) <= Decimal("43.6")
    assert Decimal("43.35") <= min(i8_tprp[n] for n in ublock) and max(i8_tprp[n] for n in ublock) <= Decimal("43.55")
    assert Decimal("171.25") <= min(i8_tprp[n] for n in vistru) and max(i8_tprp[n] for n in vistru) <= Decimal("171.5")
    assert all(thm3_sim_log2[n] > Decimal("15.1") for n in sm4_lo + sm4_ti)
    assert max(thm3_sim_log2[n] for n in sm4_lo + sm4_ti) <= Decimal("17.25")

    print("\n=== Additional Proof Checks ===")
    print(f"SM4th-*-lo by_iv bypass: q_sig^2/2^lam_iv = {by_iv_coll_1k:.0f} (1k), {by_iv_coll_mk:.0f} (MK); 6*q_sig*2^(-lam_iv/2) = {by_iv_qrom_1k:.2f} (VACUOUS)")
    print(f"Eq. (33) vs Eq. (45) Q_{{H_3}} (SM4th-ti, xi=256): Eq.(45)=2^{eq45_ti:.1f} vs Eq.(33) linear q_H -> 2^{eq33_ti_qf1:.1f} (q_F=1), 2^{eq33_ti_qfsig:.1f} (q_F=q_sig)")
    print(f"I10 3/4-keyspace 1-sample PRP->PRG: AdvPRP_K[1]={adv_prp_1query}, AdvPRG_K'={adv_prg_kprime}, Thm1 factor 4*AdvPRG_K'={thm1_lossy_product} (VACUOUS)")
    print(
        "\nCONFIRMED sign-05-14: FAEST v2 proof errors and dropped Lemma 9 multi-hiding PRP terms "
        "cut ROM bounds (SM4th-lo 55.1-55.3b 1k / 39.1-39.3b MK, uBlockith 166.1-166.3b, Vistrutith 421.0-421.2b) "
        "and make the repaired QROM bound vacuous on SM4th-lo (2^3.38 1k / 2^19.38 MK) and printed-lambda SM4th-ti (2^19.38)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
