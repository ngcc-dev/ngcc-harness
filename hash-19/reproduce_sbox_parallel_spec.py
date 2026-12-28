#!/usr/bin/env python3
"""hash-19-11: MoFang spec §2.4.1 (p. 10), §6.2.2 (p. 25), and §7.1.1 (p. 28)
print parallel S-box equations defining a non-bijective 6/8 map under every
uniform bit ordering, and §6.2.2 wrongly labels x0 as MSB, contradicting
Table 2 (p. 10) and all 12/12 submitted Reference and Optimized C trees.
"""
from __future__ import annotations

import itertools
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ID = "hash-19-11"

# Table 2 (hash-19-spec.pdf, physical/printed p. 10)
TABLE2 = [0, 5, 6, 7, 4, 3, 1, 2]


def eval_parallel(order: tuple[int, int, int]) -> list[int]:
    """Evaluate printed §2.4.1 / §6.2.2 / §7.1.1 parallel equations under bit
    positions order = (pos_x0, pos_x1, pos_x2), using the same bit positions
    for outputs.
    """
    p0, p1, p2 = order
    out = []
    for x in range(8):
        x0 = (x >> p0) & 1
        x1 = (x >> p1) & 1
        x2 = (x >> p2) & 1
        y0 = (x1 & x2) ^ x0
        y1 = (x2 & x0) ^ x1
        y2 = (x0 | x1) ^ x2
        out.append((y0 << p0) | (y1 << p1) | (y2 << p2))
    return out


def eval_sequential(order: tuple[int, int, int]) -> list[int]:
    """Evaluate sequential SEA S-box used by all 12 submitted C trees."""
    p0, p1, p2 = order
    out = []
    for x in range(8):
        x0 = (x >> p0) & 1
        x1 = (x >> p1) & 1
        x2 = (x >> p2) & 1
        y0 = (x1 & x2) ^ x0
        y1 = (y0 & x2) ^ x1
        y2 = (y0 | y1) ^ x2
        out.append((y0 << p0) | (y1 << p1) | (y2 << p2))
    return out


def mobius_anf_lsb(sbox: list[int], nbits: int = 3) -> list[set[int]]:
    """Compute exact GF(2) ANF monomial bitmasks for each output bit y_i
    (where bit 0 = x0/y0, bit 1 = x1/y1, bit 2 = x2/y2).
    """
    anfs: list[set[int]] = []
    for out_bit in range(nbits):
        f = [(sbox[x] >> out_bit) & 1 for x in range(1 << nbits)]
        for i in range(nbits):
            step = 1 << i
            for mask in range(1 << nbits):
                if mask & step:
                    f[mask] ^= f[mask ^ step]
        anfs.append({m for m, coeff in enumerate(f) if coeff})
    return anfs


def format_anf(monomials: set[int], nbits: int = 3) -> str:
    if not monomials:
        return "0"
    terms = []
    for m in sorted(monomials, key=lambda v: (v.bit_count(), v)):
        if m == 0:
            terms.append("1")
        else:
            terms.append("".join(f"x{i}" for i in range(nbits) if (m >> i) & 1))
    return " + ".join(terms)


def eval_anf_lsb(anfs: list[set[int]], nbits: int = 3) -> list[int]:
    out = []
    for x in range(1 << nbits):
        val = 0
        for b, monos in enumerate(anfs):
            acc = 0
            for m in monos:
                if (x & m) == m:
                    acc ^= 1
            val |= acc << b
        out.append(val)
    return out


def verify_source_trees() -> int:
    base = ROOT / "hash-19" / "MoFang" / "Implementations"
    ref_variants = [
        "MoFang-256",
        "MoFang-512",
        "MoFang-768",
        "MoFang-1024",
        "MoFang-256-XOF",
        "MoFang-768-XOF",
    ]
    checked = 0
    for var in ref_variants:
        path = base / "Reference_Implementation" / var / "CryptHash_AlgorithmInstance.c"
        text = path.read_text(encoding="utf-8")
        assert "out0 = (in1 & in2) ^ in0;" in text, f"{path}: missing out0"
        assert "out1 = (out0 & in2) ^ in1;" in text, f"{path}: missing sequential out1"
        assert "out2 = (out0 | out1) ^ in2;" in text, f"{path}: missing sequential out2"
        checked += 1

    for var in ("MoFang-768", "MoFang-1024", "MoFang-768-XOF"):
        path = base / "Optimized_Implementation" / var / "CryptHash_AlgorithmInstance.c"
        text = path.read_text(encoding="utf-8")
        assert "out0 = _mm_xor_si128(_mm_and_si128(in1, in2), in0);" in text, f"{path}: missing SSE out0"
        assert "out1 = _mm_xor_si128(_mm_and_si128(out0, in2), in1);" in text, f"{path}: missing SSE sequential out1"
        assert "out2 = _mm_xor_si128(_mm_or_si128(out0, out1), in2);" in text, f"{path}: missing SSE sequential out2"
        checked += 1

    for var in ("MoFang-256", "MoFang-512", "MoFang-256-XOF"):
        path = base / "Optimized_Implementation" / var / "CryptHash_AlgorithmInstance.c"
        text = path.read_text(encoding="utf-8")
        for idx in (0, 1):
            assert f"TmpS[0] = (K[{idx}][0][1] & K[{idx}][0][2]) ^ K[{idx}][0][0];" in text, path
            assert f"TmpS[1] = (TmpS[0] & K[{idx}][0][2]) ^ K[{idx}][0][1];" in text, path
            assert f"TmpS[2] = (TmpS[0] | TmpS[1]) ^ K[{idx}][0][2];" in text, path
        assert "B[i][0] = (A[i][1] & A[i][2]) ^ A[i][0];" in text, path
        assert "B[i][1] = (B[i][0] & A[i][2]) ^ A[i][1];" in text, path
        assert "B[i][2] = (B[i][0] | B[i][1]) ^ A[i][2];" in text, path
        checked += 1

    add_dir = base / "Additional_Implementation"
    if add_dir.exists():
        add_src = [p for p in add_dir.rglob("*") if p.is_file() and p.suffix in {".c", ".cpp", ".v", ".sv"}]
        assert not add_src, f"unexpected Additional_Implementation sources: {add_src}"

    assert checked == 12, f"expected 12 C trees, checked {checked}"
    return checked


def main() -> int:
    # 1. Table 2 sanity control
    assert len(set(TABLE2)) == 8, "Table 2 must be bijective"

    # 2. Printed parallel equations (§2.4.1 p. 10, §6.2.2 p. 25, & §7.1.1 p. 28)
    par_lsb = eval_parallel((0, 1, 2))
    par_msb = eval_parallel((2, 1, 0))
    assert par_lsb == [0, 5, 6, 7, 4, 3, 3, 0], f"unexpected par_lsb: {par_lsb}"
    assert len(set(par_lsb)) == 6
    assert par_lsb[0] == par_lsb[7] == 0 and par_lsb[5] == par_lsb[6] == 3
    mismatches_lsb = [x for x in range(8) if par_lsb[x] != TABLE2[x]]
    assert mismatches_lsb == [6, 7], f"unexpected mismatches: {mismatches_lsb}"

    assert par_msb == [0, 1, 3, 6, 5, 6, 7, 0], f"unexpected par_msb: {par_msb}"
    assert len(set(par_msb)) == 6

    bijective_perms = 0
    for perm in itertools.permutations((0, 1, 2)):
        tbl = eval_parallel(perm)
        assert len(set(tbl)) == 6
        if len(set(tbl)) == 8:
            bijective_perms += 1
    assert bijective_perms == 0

    # 3. Sequential SEA S-box controls (LSB-first matches Table 2; MSB-first does not)
    seq_lsb = eval_sequential((0, 1, 2))
    seq_msb = eval_sequential((2, 1, 0))
    assert seq_lsb == TABLE2 and len(set(seq_lsb)) == 8
    assert seq_msb == [0, 1, 3, 4, 5, 6, 7, 2] and seq_msb != TABLE2

    # 4. Exact GF(2) ANF of Table 2 (LSB-first: bit 0 = x0)
    anfs = mobius_anf_lsb(TABLE2, 3)
    expected_anfs = [
        {0b001, 0b110},                 # y0 = x0 + x1x2
        {0b010, 0b101, 0b110},          # y1 = x1 + x0x2 + x1x2
        {0b001, 0b010, 0b100, 0b011},   # y2 = x0 + x1 + x2 + x0x1
    ]
    assert anfs == expected_anfs, f"unexpected ANF: {anfs}"
    assert eval_anf_lsb(anfs, 3) == TABLE2

    # 5. All 12/12 submitted C trees implement sequential LSB-first S-box
    trees = verify_source_trees()

    print(f"  Parallel §2.4.1/§6.2.2/§7.1.1 LSB-first: {par_lsb} (image 6/8; collisions 0,7->0, 5,6->3; differs from Table 2 at x={mismatches_lsb})")
    print(f"  Parallel §2.4.1/§6.2.2/§7.1.1 MSB-first: {par_msb} (image 6/8); uniform bit-order permutations bijective: {bijective_perms}/6")
    print(f"  Sequential control LSB-first:            {seq_lsb} == Table 2 (bijective 8/8)")
    print(f"  Sequential MSB-first (§6.2.2):           {seq_msb} != Table 2 (contradicts §6.2.2 x0=MSB claim)")
    print(f"  Exact LSB-first ANF of Table 2:          y0={format_anf(anfs[0])}; y1={format_anf(anfs[1])}; y2={format_anf(anfs[2])}")
    print(f"  Source check: {trees}/12 Reference and Optimized C trees implement the sequential LSB-first S-box")
    print(f"PASS {ID}: printed parallel S-box (§§2.4.1, 6.2.2, 7.1.1) is 6/8 non-bijective across all 6 bit orderings while sequential LSB-first matches Table 2 and all {trees}/12 C trees")
    return 0


if __name__ == "__main__":
    sys.exit(main())
