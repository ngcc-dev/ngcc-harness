#!/usr/bin/env python3
"""Executable source & concrete-bound witness for sign-12-11 (Galas).

Pure Python 3 stdlib; zero repository writes; inspects submitted source trees
under sign-12/Implementations/ directly without requiring specification PDFs.
"""
from __future__ import annotations

import math
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
SETS = ("160S", "160F", "256S", "256F", "384S", "384F", "512S", "512F")

# Expected Table 9 parameters: (lam, tau, w_grind, T_open, L)
EXPECTED_PARAMS = {
    "160S": (160, 14, 7, 132, 27648),
    "160F": (160, 20, 8, 144, 4096),
    "256S": (256, 21, 7, 218, 79872),
    "256F": (256, 35, 12, 232, 4416),
    "384S": (384, 32, 6, 336, 118784),
    "384F": (384, 48, 6, 332, 11520),
    "512S": (512, 42, 8, 456, 172032),
    "512F": (512, 64, 6, 445, 15616),
}


def compute_L(lam: int, wg: int, tau: int) -> int:
    k = (lam - wg) // tau + 1
    tau1 = (lam - wg) % tau
    tau0 = tau - tau1
    return tau1 * (1 << k) + tau0 * (1 << (k - 1))


def parse_ref_instances(instances_c: str) -> dict[str, tuple[int, int, int, int, int]]:
    pat = re.compile(
        r"GALAS_(\d+[SF])_PS\s*=\s*\{\s*\{\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),"
    )
    out: dict[str, tuple[int, int, int, int, int]] = {}
    for m in pat.finditer(instances_c):
        tag = m.group(1)
        lam, tau, wg, topen = int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5))
        out[tag] = (lam, tau, wg, topen, compute_L(lam, wg, tau))
    return out


def parse_opt_instances(params_hpp: str) -> dict[str, tuple[int, int, int, int, int]]:
    pat = re.compile(
        r"using\s+galas_ngcc_(\d+)([sf])\s*=\s*parameter_set<"
        r"secpar::s(\d+),\s*(\d+),\s*owf::galas_owf,\s*prg::(\w+),\s*prg::(\w+),"
        r"\s*leaf_hash::(\w+),\s*(\d+),\s*\{bavc::one_tree,\s*(\d+)\}>"
    )
    out: dict[str, tuple[int, int, int, int, int]] = {}
    for m in pat.finditer(params_hpp):
        tag = f"{m.group(1)}{m.group(2).upper()}"
        lam, tau, wg, topen = int(m.group(3)), int(m.group(4)), int(m.group(8)), int(m.group(9))
        assert (m.group(5), m.group(6), m.group(7)) == ("shake", "shake", "shake"), (
            f"Unexpected PRG/leaf_hash for {tag}: {m.groups()[4:7]}"
        )
        out[tag] = (lam, tau, wg, topen, compute_L(lam, wg, tau))
    return out


def main() -> int:
    ref_sig_blobs: list[bytes] = []
    ref_inst_c_blobs: list[bytes] = []
    ref_inst_h_blobs: list[bytes] = []
    ref_ro_h_blobs: list[bytes] = []
    opt_params_blobs: list[bytes] = []
    opt_test_blobs: list[bytes] = []
    opt_api_blobs: list[bytes] = []

    for s in SETS:
        ref_dir = HERE / "Implementations" / "Reference_Implementation" / f"Galas-{s}"
        opt_dir = HERE / "Implementations" / "Optimized_Implementation" / f"Galas-{s}"
        ref_sig_blobs.append((ref_dir / "ngcc" / "SIG_AlgorithmInstance.c").read_bytes())
        ref_inst_c_blobs.append((ref_dir / "galas" / "instances.c").read_bytes())
        ref_inst_h_blobs.append((ref_dir / "galas" / "instances.h").read_bytes())
        ref_ro_h_blobs.append((ref_dir / "galas" / "random_oracle.h").read_bytes())
        opt_params_blobs.append((opt_dir / "parameters.hpp").read_bytes())
        opt_test_blobs.append((opt_dir / "test_sign.cpp").read_bytes())
        opt_api_blobs.append((opt_dir / "api.hpp").read_bytes())

    assert len(set(ref_sig_blobs)) == 1, "Reference SIG_AlgorithmInstance.c differs across trees"
    assert len(set(ref_inst_c_blobs)) == 1, "Reference instances.c differs across trees"
    assert len(set(ref_inst_h_blobs)) == 1, "Reference instances.h differs across trees"
    assert len(set(ref_ro_h_blobs)) == 1, "Reference random_oracle.h differs across trees"
    assert len(set(opt_params_blobs)) == 1, "Optimized parameters.hpp differs across trees"
    assert len(set(opt_test_blobs)) == 1, "Optimized test_sign.cpp differs across trees"
    assert len(set(opt_api_blobs)) == 1, "Optimized api.hpp differs across trees"

    ref_sig = ref_sig_blobs[0].decode("utf-8")
    ref_inst_c = ref_inst_c_blobs[0].decode("utf-8")
    ref_inst_h = ref_inst_h_blobs[0].decode("utf-8")
    ref_ro_h = ref_ro_h_blobs[0].decode("utf-8")
    opt_params_text = opt_params_blobs[0].decode("utf-8")
    opt_test = opt_test_blobs[0].decode("utf-8")
    opt_api = opt_api_blobs[0].decode("utf-8")

    # 1. Verify strictly deterministic hash_r_iv_pre (no rho) in all 8 Reference trees
    m_fn = re.search(
        r"static void hash_r_iv_pre\(([^)]*)\)\s*\{([^}]*)\}",
        ref_sig,
        re.S,
    )
    assert m_fn is not None, "Missing hash_r_iv_pre in Reference SIG_AlgorithmInstance.c"
    sig_params, sig_body = m_fn.group(1), m_fn.group(2)
    assert "rho" not in sig_params and "rand" not in sig_params
    updates = re.findall(r"galas_H3_update\([^;]+\);", sig_body)
    assert len(updates) == 2 and "sk_key" in updates[0] and "mu" in updates[1], (
        f"Unexpected H3 updates: {updates}"
    )
    assert "hash_r_iv_pre(rootkey, iv_pre, sk_k, lb, mu, 2 * lb, lambda);" in ref_sig

    # Verify Optimized test_sign.cpp passes nullptr, 0 (deterministic) and record api.hpp nuance
    assert re.search(
        r"faest_sign<P>\(\s*sig\.data\(\),\s*\(const uint8_t\*\)msg,\s*msg_len,\s*sk_packed\.data\(\),\s*nullptr,\s*0\)",
        opt_test,
        re.S,
    ), "Expected deterministic faest_sign(..., nullptr, 0) in Optimized test_sign.cpp"
    api_has_rand = bool(
        re.search(r"rand_bytes\(random_seed,\s*sizeof\(random_seed\)\);\s*faest_sign<P>", opt_api, re.S)
    )
    assert api_has_rand, "Expected unadapted FAEST api.hpp rand_bytes wrapper nuance"

    # 2. Verify fixed 20-byte (160-bit) IV across all 8 Reference & Optimized trees
    m_ref_iv1 = re.search(r"#define\s+GALAS_IV_SIZE\s+(\d+)", ref_inst_h)
    m_ref_iv2 = re.search(r"#define\s+GALAS_IV_SIZE\s+(\d+)", ref_ro_h)
    m_opt_iv = re.search(r"constexpr\s+std::size_t\s+SIG_IV_BYTES\s*=\s*(\d+);", opt_params_text)
    assert m_ref_iv1 and int(m_ref_iv1.group(1)) == 20
    assert m_ref_iv2 and int(m_ref_iv2.group(1)) == 20
    assert m_opt_iv and int(m_opt_iv.group(1)) == 20
    n_iv = 20 * 8

    # 3. Verify all 8 Table 9 parameter sets in both Reference and Optimized code
    ref_params = parse_ref_instances(ref_inst_c)
    opt_params = parse_opt_instances(opt_params_text)
    assert ref_params == EXPECTED_PARAMS, f"Reference params mismatch: {ref_params}"
    assert opt_params == EXPECTED_PARAMS, f"Optimized params mismatch: {opt_params}"

    print(
        "Galas sign-12-11 source audit: 8/8 Reference SIG_AlgorithmInstance.c strictly deterministic "
        "(H3(sk_k, mu), no rho); 8/8 Optimized test_sign.cpp pass (nullptr, 0) "
        "[note: unadapted FAEST wrapper api.hpp:58-60 still calls rand_bytes]; "
        f"fixed n_iv = {n_iv} bits (20 B) across all 16 trees"
    )
    print()

    qsig64 = 2**64
    qsig80 = 2**80

    # Pre-IV escape hatch: 3 * Q_sig * sqrt((t + Q_sig) / 2^160) at t=0
    pre_iv_thresh = (n_iv / 2.0 - math.log2(3.0)) * 2.0 / 3.0
    pre_iv_64 = 3.0 * qsig64 * math.sqrt(qsig64 / (2.0**n_iv))
    pre_iv_80 = 3.0 * qsig80 * math.sqrt(qsig80 / (2.0**n_iv))
    assert abs(pre_iv_thresh - 52.2767) < 0.01
    assert pre_iv_64 > 1.0 and pre_iv_80 > 1.0

    header = (
        f"{'Set':<11} {'lam':>3} {'tau':>3} {'L':>6} {'D':>2} {'niv':>3} | "
        f"{'L10.52 2^80 (t=1/qbits)':>23} | {'L10.52 2^64(H1)':>15} | "
        f"{'Cor10.54 2^80':>14} | {'PreIV 2^80':>12} | {'I7 ROM/QROM 2^80':>16}"
    )
    print(header)
    print("-" * len(header))

    i7_rom_vals: list[float] = []
    i7_qrom_vals: list[float] = []

    for s in SETS:
        lam, tau, _wg, _topen, L = ref_params[s]
        D = math.ceil(math.log2(L))

        # I8: repaired FAEST v3 Lemma 10.52
        lem_floor80 = 6.0 * qsig80 * math.sqrt(3.0) / (2.0 ** (lam / 2))
        lem_t1_80 = 6.0 * qsig80 * math.sqrt(D + 4.0) / (2.0 ** (lam / 2))
        lem_qbits80 = lam / 2.0 - 80.0 - math.log2(6.0 * math.sqrt(D + 1.0))
        lem_q64_h1 = 6.0 * qsig64 * math.sqrt(
            (D + 1.0 + 3.0 * math.sqrt((tau + 1.0) * qsig64)) / (2.0**lam)
        )

        # FAEST Cor. 10.54: 10 * (tau + 3) * Q^2 / 2^lam with Q >= (tau + 4) * Q_sig
        cor1054 = 10.0 * (tau + 3) * (((tau + 4) * qsig80) ** 2) / (2.0**lam)
        cor1054_log2 = math.log2(cor1054)

        # Cited I7 single-key PRP hybrid: 2 * Q_sig * tau * (D + 1)
        i7_rom80 = math.log2(2.0 * qsig80 * tau * (D + 1))
        i7_qrom80 = 0.5 * i7_rom80
        i7_rom_vals.append(i7_rom80)
        i7_qrom_vals.append(i7_qrom80)

        if lam == 160:
            assert lem_floor80 > 1.0 and abs(lem_floor80 - 6.0 * math.sqrt(3.0)) < 1e-9
            assert lem_t1_80 > 1.0
            assert lem_q64_h1 > 1.0
            assert cor1054 > 1.0
            l1052_str = f"{lem_t1_80:6.2f} (>1) / vac"
            l64_str = f"{lem_q64_h1:6.2f} (>1)"
            c54_str = f"2^{cor1054_log2:5.2f} (>1)"
        else:
            l1052_str = f"{lem_t1_80:8.2e} / {lem_qbits80:6.2f}b"
            l64_str = f"{lem_q64_h1:15.2e}"
            c54_str = f"2^{cor1054_log2:6.2f}"

        pre_iv_str = f"2^{math.log2(pre_iv_80):5.2f} (>1)"
        print(
            f"Galas-{s:<5} {lam:>3} {tau:>3} {L:>6} {D:>2} {n_iv:>3} | "
            f"{l1052_str:>23} | {l64_str:>15} | {c54_str:>14} | "
            f"{pre_iv_str:>12} | {i7_rom80:6.2f} / {i7_qrom80:5.2f}"
        )

    print()
    print(f"Lemma 10.52 unconditional floor at Galas-160, Q_sig=2^80 (AdvPRP=0, Q_1=1): 6*sqrt(3) = {6*math.sqrt(3):.3f} (> 1)")
    print(
        f"Pre-IV reprogramming bound (n_iv=160, ALL 8 sets): vacuous (>1) from Q_sig >= 2^{pre_iv_thresh:.2f} "
        f"(2^{math.log2(pre_iv_64):.2f} at 2^64, 2^{math.log2(pre_iv_80):.2f} at 2^80)"
    )
    print(
        f"CONFIRMED sign-12-11 Galas: deterministic signing (no rho) leaves all 8 sets outside cited FAEST QROM proof; "
        f"Galas-160S/F vacuous (>1) under Lemma 10.52 and Cor. 10.54 at 2^80; "
        f"fixed n_iv=160 pre-IV bound vacuous (>1) across all 8 sets from Q_sig >= 2^{pre_iv_thresh:.2f}; "
        f"cited I7 PRP loss {min(i7_rom_vals):.2f}-{max(i7_rom_vals):.2f}b ROM ({min(i7_qrom_vals):.2f}-{max(i7_qrom_vals):.2f}b QROM)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
