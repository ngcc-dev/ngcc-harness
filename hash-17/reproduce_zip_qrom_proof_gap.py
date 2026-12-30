#!/usr/bin/env python3
"""hash-17-7: MasterCube Section 4.6 applies invertible-permutation quantum sponge
bounds to the 1536-bit two-branch ZIP function Cube-f, with a unit-constant
displayed-term crossover at 2^87.6 queries for MasterCube-1024 (under an
unspecified big-O leading constant).

Pure Python 3 stdlib witness inspecting the archived Round-1 MasterCube
implementations under hash-17/MasterCube/Implementations/ directly (no spec PDF
required; does not evaluate or witness the 2026-12-29 UTC proposed Section 4.6
revision):
  1. Parses MasterCube-{512,768,1024}.c in Reference_Implementation and
     Optimized_Implementation to verify:
     - 1536-bit state (uint16_t row[12][8] = 12*8*16 = 1536 bits in Reference;
       __m256i state[6] = 6*256 = 1536 bits in Optimized) — refuting Theorem 2's
       description of Cube-f as "the XOR of two independent 512-bit PRPs".
     - N_ROUNDS = 18 (9 forward rounds XOR 9 inverse rounds) in zip_prf
       (:279-299 Reference) and zip_prf_avx2 (:333-351 Optimized), confirming
       Cube-f is assembled as a two-branch 1536-bit ZIP construction P_1(A) XOR
       P_2(A) with no inverse-oracle interface (these source pattern checks
       verify the two-branch ZIP structure rather than proving non-invertibility
       of an arbitrary XOR of permutations).
     - Exact (n, r, c) parameters and squeeze block counts ceil(n/r) = 1, 2, 3
       (confirming Corollary 2's single-block y in {0,1}^r mismatches -768 and -1024).
  2. Evaluates Corollaries 1-2's displayed term q^5 * n * 2^-min(r,c) from the
     printed O(q^5 * n * 2^-min(r,c)) bound (whose big-O constant is unspecified,
     so these are unit-constant displayed-term crossovers rather than concrete
     certified query ceilings) in arbitrary-precision Decimal arithmetic:
     - MasterCube-512:  2^113.40 queries (2^115.20 without n),
     - MasterCube-768:  2^138.88 queries (2^140.80 without n),
     - MasterCube-1024: 2^87.60  queries (2^89.60  without n) — 25.80 bits lower
       than MasterCube-512 and far below generic quantum targets.
  3. Quantifies Theorem 1's capacity zero-preimage target (~2^r solutions,
     Grover complexity O(2^(c/2)) = 2^288, 2^416, 2^544) vs Theorem 2's
     full-state fixed-point / differential confusion.
"""

import math
import os
import re
import sys
from decimal import Decimal, getcontext
from pathlib import Path

ID = "hash-17-7"
getcontext().prec = 80
LN2 = Decimal(2).ln()

# Expected MasterCube instances: (name, n, r, c, state_b)
EXPECTED = (
    ("MasterCube-512",   512, 960,  576, 1536),
    ("MasterCube-768",   768, 704,  832, 1536),
    ("MasterCube-1024", 1024, 448, 1088, 1536),
)


def fail(msg: str) -> None:
    print(f"NOT CONFIRMED {ID}: {msg}")
    sys.exit(1)


def log2_dec(x: Decimal) -> Decimal:
    return x.ln() / LN2


def find_impl_root() -> Path:
    here = Path(__file__).resolve().parent
    root = Path(os.environ.get("NGCC_ROOT", str(here.parent))).resolve()
    for cand in (
        root / "hash-17" / "MasterCube" / "Implementations",
        here / "MasterCube" / "Implementations",
    ):
        if cand.is_dir():
            return cand
    fail(f"could not locate hash-17/MasterCube/Implementations from {here} or NGCC_ROOT={root}")
    raise AssertionError("unreachable")


def line_of(lines: list[str], needle: str, path: Path) -> int:
    for idx, line in enumerate(lines, 1):
        if needle in line:
            return idx
    fail(f"expected pattern {needle!r} not found in {path}")
    raise AssertionError("unreachable")


def inspect_implementations(impl_root: Path) -> list[dict[str, int | str]]:
    parsed: list[dict[str, int | str]] = []
    for name, exp_n, exp_r, exp_c, exp_b in EXPECTED:
        ref_path = impl_root / "Reference_Implementation" / name / f"{name}.c"
        opt_path = impl_root / "Optimized_Implementation" / name / f"{name}.c"
        for p in (ref_path, opt_path):
            if not p.is_file():
                fail(f"expected submitted source file missing: {p}")

        ref_src = ref_path.read_text(encoding="utf-8", errors="replace")
        ref_lines = ref_src.splitlines()

        # Verify N_ROUNDS = 18
        m_rounds = re.search(r"static\s+const\s+int\s+N_ROUNDS\s*=\s*(\d+)\s*;", ref_src)
        if not m_rounds or int(m_rounds.group(1)) != 18:
            fail(f"{ref_path}: expected N_ROUNDS = 18")

        # Verify 1536-bit state inside struct mc_state: uint16_t row[12][8]
        m_mc = re.search(
            r"struct\s+mc_state\s*\{.*?uint16_t\s+row\[(\d+)\]\[(\d+)\]\s*;",
            ref_src,
            re.DOTALL,
        )
        if not m_mc:
            fail(f"{ref_path}: missing uint16_t row[12][8] in struct mc_state")
        rows, cols = int(m_mc.group(1)), int(m_mc.group(2))
        state_bits = rows * cols * 16
        if state_bits != exp_b:
            fail(f"{ref_path}: struct mc_state width {state_bits} != expected {exp_b}")

        # Verify two-branch ZIP transformation zip_prf (_core XOR _core_inverse)
        zip_start = line_of(ref_lines, "static inline void zip_prf(struct mc_state *state)", ref_path)
        zip_call = line_of(ref_lines, "    zip_prf(state);", ref_path)
        zip_block = "\n".join(ref_lines[zip_start - 1 : zip_call + 2])
        for needle in (
            "_core(state, N_ROUNDS / 2);",
            "_core_inverse(&state_copy, N_ROUNDS / 2);",
            "state->data.row[i][j] ^= state_copy.data.row[i][j];",
        ):
            if needle not in zip_block:
                fail(f"{ref_path}: zip_prf missing expected ZIP operation {needle!r}")

        # Extract digest_bits (n) and block_bits (r) from MasterCube{n}_plain
        m_n = re.search(r"digest_bits\s*=\s*(\d+)\s*,", ref_src)
        m_r = re.search(r"block_bits\s*=\s*(\d+)\b", ref_src)
        if not m_n or not m_r:
            fail(f"{ref_path}: could not extract digest_bits / block_bits")
        n_bits = int(m_n.group(1))
        r_bits = int(m_r.group(1))
        c_bits = state_bits - r_bits
        if (n_bits, r_bits, c_bits) != (exp_n, exp_r, exp_c):
            fail(f"{ref_path}: extracted (n,r,c)=({n_bits},{r_bits},{c_bits}) != ({exp_n},{exp_r},{exp_c})")

        # Verify _sponge_squeeze_helper computes multi-block squeezing
        if "const int n_block = (digest_bytes + block_bytes - 1) / block_bytes;" not in ref_src:
            fail(f"{ref_path}: expected squeeze n_block formula in _sponge_squeeze_helper")
        squeeze_blocks = (n_bits + r_bits - 1) // r_bits

        # Verify Optimized AVX2 tree matches 1536-bit state (__m256i state[6]) and zip_prf_avx2
        opt_src = opt_path.read_text(encoding="utf-8", errors="replace")
        opt_lines = opt_src.splitlines()
        m_orounds = re.search(r"static\s+const\s+int\s+N_ROUNDS_avx2\s*=\s*(\d+)\s*;", opt_src)
        if not m_orounds or int(m_orounds.group(1)) != 18:
            fail(f"{opt_path}: expected N_ROUNDS_avx2 = 18")
        opt_start = line_of(opt_lines, "static inline void zip_prf_avx2(__m256i state[6])", opt_path)
        opt_call = line_of(opt_lines, "    zip_prf_avx2(state);", opt_path)
        opt_block = "\n".join(opt_lines[opt_start - 1 : opt_call + 2])
        for needle in (
            "_core_round_avx2(state, i);",
            "_core_inverse_round_avx2(state_copy, N_ROUNDS_avx2 / 2 - 1 - i);",
            "_mm256_xor_si256(state[i], state_copy[i]);",
        ):
            if needle not in opt_block:
                fail(f"{opt_path}: zip_prf_avx2 missing expected ZIP operation {needle!r}")

        parsed.append(
            {
                "name": name,
                "n": n_bits,
                "r": r_bits,
                "c": c_bits,
                "b": state_bits,
                "rounds": 18,
                "squeeze_blocks": squeeze_blocks,
                "ref_zip_lines": f"{zip_start}-{zip_call + 2}",
                "opt_zip_lines": f"{opt_start}-{opt_call}",
            }
        )
        print(
            f"source {name:15s}: state={state_bits}b (row[{rows}][{cols}], AVX2 6x256b), "
            f"N_ROUNDS=18 (9 fwd XOR 9 inv), r={r_bits}, c={c_bits}, n={n_bits}, "
            f"squeeze_blocks={squeeze_blocks}, zip_prf=:{zip_start}-{zip_call + 2}, "
            f"zip_prf_avx2=:{opt_start}-{opt_call}"
        )
    return parsed


def evaluate_qrom_bounds(instances: list[dict[str, int | str]]) -> list[tuple[str, Decimal, Decimal]]:
    ceilings: list[tuple[str, Decimal, Decimal]] = []
    print("QROM bound analysis (§4.6 Corollaries 1-2: O(q^5 * n * 2^-min(r,c))):")
    for inst in instances:
        name = str(inst["name"])
        n = int(inst["n"])
        r = int(inst["r"])
        c = int(inst["c"])
        b = int(inst["b"])
        squeeze_blocks = int(inst["squeeze_blocks"])

        min_rc = min(r, c)
        min_label = "c" if c < r else "r"

        # Bound hits 1 at q^5 * n * 2^-min(r,c) = 1  =>  log2(q) = (min(r,c) - log2(n)) / 5
        log2_n = log2_dec(Decimal(n))
        q_with_n = (Decimal(min_rc) - log2_n) / Decimal(5)
        q_no_n = Decimal(min_rc) / Decimal(5)

        # Generic quantum benchmarks (BHT/CNS collision 2^(n/3), Grover preimage 2^(n/2))
        q_coll_generic = Decimal(n) / Decimal(3)
        q_pre_generic = Decimal(n) / Decimal(2)
        gap_coll = q_coll_generic - q_with_n
        gap_pre = q_pre_generic - q_with_n

        # Theorem 1 capacity-zero-preimage target: ~2^r solutions in {0,1}^b, Grover O(2^(c/2))
        grover_cap_zero = Decimal(c) / Decimal(2)

        # Width mismatch in Theorem 2: claims "two independent 512-bit PRPs" vs 1536-bit state
        if b != 3 * 512:
            fail(f"{name}: expected 1536-bit state = 3 * 512")

        print(
            f"  {name:15s}: min(r,c)={min_rc:3d} ({min_label}) | "
            f"unit-const crossover q=2^{q_with_n:.2f} (no-n: 2^{q_no_n:.2f}) | "
            f"vs generic Q-coll 2^{q_coll_generic:.2f} (short by {gap_coll:.2f}b) & "
            f"Q-pre 2^{q_pre_generic:.2f} (short by {gap_pre:.2f}b) | "
            f"cap-zero Grover 2^{grover_cap_zero:.1f} (~2^{r} solns) | "
            f"squeeze={squeeze_blocks} blk(s)"
        )
        ceilings.append((name, q_with_n, q_no_n))

    # Verify exact numerical expectations and non-monotonicity (-1024 < -512 < -768)
    expected_with_n = (Decimal("113.40"), Decimal("138.88"), Decimal("87.60"))
    expected_no_n = (Decimal("115.20"), Decimal("140.80"), Decimal("89.60"))
    for (name, q_n, q_0), exp_qn, exp_q0 in zip(ceilings, expected_with_n, expected_no_n):
        if abs(q_n - exp_qn) > Decimal("0.01"):
            fail(f"{name}: q_max={q_n:.4f} differs from expected {exp_qn}")
        if abs(q_0 - exp_q0) > Decimal("0.01"):
            fail(f"{name}: q_max(no n)={q_0:.4f} differs from expected {exp_q0}")

    q512, q768, q1024 = ceilings[0][1], ceilings[1][1], ceilings[2][1]
    if not (q1024 < q512 < q768):
        fail(f"expected non-monotonicity q1024 < q512 < q768, got {q1024}, {q512}, {q768}")

    diff_1024_512 = q512 - q1024
    diff_1024_768 = q768 - q1024
    print(
        f"non-monotonicity: MasterCube-1024 displayed-term crossover (2^{q1024:.2f}) is "
        f"{diff_1024_512:.2f} bits lower than MasterCube-512 (2^{q512:.2f}) and "
        f"{diff_1024_768:.2f} bits lower than MasterCube-768 (2^{q768:.2f})"
    )
    return ceilings


def main() -> int:
    impl_root = find_impl_root()
    instances = inspect_implementations(impl_root)
    ceilings = evaluate_qrom_bounds(instances)

    q512, q768, q1024 = ceilings[0][1], ceilings[1][1], ceilings[2][1]
    q512_0, q768_0, q1024_0 = ceilings[0][2], ceilings[1][2], ceilings[2][2]
    print(
        f"PROOF-GAP {ID}: MasterCube Reference/Optimized code implements the 1536-bit "
        f"18-round two-branch ZIP structure (9 fwd XOR 9 inv, with no inverse-oracle "
        f"interface, rather than two 512-bit PRPs; pattern checks verify the ZIP source "
        f"structure rather than proving non-invertibility); "
        f"Section 4.6 Corollaries 1-2's displayed O(q^5 * n * 2^-min(r,c)) term (unspecified leading constant) "
        f"has unit-constant crossovers at 2^{q512:.2f} / 2^{q768:.2f} / 2^{q1024:.2f} queries "
        f"(without n: 2^{q512_0:.2f} / 2^{q768_0:.2f} / 2^{q1024_0:.2f}) — "
        f"2^{q1024:.1f} at MasterCube-1024 (25.80b lower than MasterCube-512), "
        f"and Corollary 2's single-block y in {{0,1}}^r mismatches 2-block -768 and 3-block -1024 squeezing "
        f"(archived Round-1 checks only; proposed Section 4.6 draft not evaluated by this script)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
